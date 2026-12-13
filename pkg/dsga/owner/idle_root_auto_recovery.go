package owner

import (
	"context"
	"errors"
	"net/http"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"k8s.io/klog/v2"
)

// This process-local selection belongs to one intact Owner. A new Owner may
// inspect the durable closure, while preserving the existing operator path for
// recovering a closure whose original observation class is unavailable.
type idleRootRecovery struct {
	owner    journal.Owner
	instance control.Instance
	selector string
	policy   idleRecoveryPolicy
	nextRead time.Time
	deadline time.Time
}

func idleRootResponseContext(err error) (status int, part string) {
	// The original Root observation returns a single typed error. Joined or
	// wrapped errors can also describe a separate failed safety predicate.
	failure, ok := err.(*resourceguard.ClientError)
	if !ok || failure == nil || failure.Code != "response_unconfirmed" {
		return 0, ""
	}
	if failure.HTTPStatus >= 100 && failure.HTTPStatus <= 599 {
		status = failure.HTTPStatus
	}
	return status, failure.ResponsePart()
}

func transientIdleRootResponse(stage string, err error) bool {
	if stage != "root_state_read" && stage != "root_process_read" {
		return false
	}
	status, part := idleRootResponseContext(err)
	switch status {
	case http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		return true
	case http.StatusOK:
		return part == "body_read"
	default:
		return false
	}
}

func (r *idleRootRecovery) matches(m journal.Model) bool {
	c := m.ServiceClosure
	if c == nil || m.Active != nil || m.MigrationBlocksResources() || m.PGInstance == nil || *m.PGInstance != r.instance || m.Owner != r.owner ||
		c.Origin != r.owner || c.Reason != "idle_source_unconfirmed" || c.SuspensionOperation != "" ||
		c.Original != nil || c.Continuation != nil || c.Reopen != nil || c.Rearm != nil || c.RearmContinuation != nil {
		return false
	}
	return c.Phase == journal.Settled && c.CommandSHA256 == r.selector && c.Request.Instance == r.instance &&
		!c.Request.Open && c.Receipt != nil && c.Receipt.Confirms() && !c.Receipt.Observed.AdmissionOpen
}

// 只借用原策略的采样节奏。v3 固定内存只配置缓存策略，不能为恢复
// 注入第二个内存策略。策略被替换、停止或有提案待决时丢弃本地选择。
type idleRecoveryPolicy struct {
	memory   *automaticMemory
	cache    *automaticCache
	interval time.Duration
	gap      time.Duration
}

func (w *PGWorker) currentIdleRecoveryPolicy() (idleRecoveryPolicy, bool) {
	var interval, gap uint
	if w.suspensionOperation != "" || w.runtimeStatus != nil && (w.runtimeStatus.State != "applied" ||
		w.runtimeStatus.AppliedGeneration != w.runtimeStatus.DesiredGeneration ||
		w.runtimeStatus.AppliedSHA256 != w.runtimeStatus.DesiredSHA256) {
		return idleRecoveryPolicy{}, false
	}
	switch {
	case w.automatic != nil && w.cacheAutomatic == nil && w.automatic.pending == nil:
		c := w.automatic.config
		interval, gap = c.SampleIntervalSeconds, c.MaximumSampleGapSeconds
	case w.automatic == nil && w.cacheAutomatic != nil && !w.pendingAutomaticCache() &&
		w.cacheAutomatic.engine != nil && w.cacheAllocationSource != nil && w.qualification != nil &&
		w.cacheAllocationSource.Claim != w.qualification.Claim:
		c := w.cacheAutomatic.config.Policy
		interval, gap = c.SampleIntervalSeconds, c.MaximumSampleGapSeconds
	default:
		return idleRecoveryPolicy{}, false
	}
	if interval == 0 || interval >= gap {
		return idleRecoveryPolicy{}, false
	}
	return idleRecoveryPolicy{memory: w.automatic, cache: w.cacheAutomatic, interval: time.Duration(interval) * time.Second, gap: time.Duration(gap) * time.Second}, true
}

func (w *PGWorker) rememberIdleRootRecovery(m journal.Model, err error) {
	selected, ok := w.currentIdleRecoveryPolicy()
	if !ok || w.idleServiceDiagnostic == nil || m.ServiceClosure == nil || m.PGInstance == nil ||
		w.client.AdmissionPolicy() != control.AdmissionPolicyEnforcedBudget ||
		!transientIdleRootResponse(w.idleServiceDiagnostic.Stage(), err) {
		return
	}
	now := time.Now()
	// Reuse the original qualified automatic policy's configured cadence and
	// sample gap. No timer can extend the exact closed Owner's authority.
	w.idleRootRecovery = &idleRootRecovery{
		owner: m.Owner, instance: *m.PGInstance, selector: m.ServiceClosure.CommandSHA256,
		policy: selected, nextRead: now.Add(selected.interval),
		deadline: now.Add(selected.gap),
	}
}

func (w *PGWorker) advanceIdleRootRecovery(ctx context.Context) (bool, pgexec.Progress, error) {
	r := w.idleRootRecovery
	if r == nil {
		return false, pgexec.AwaitingFact, nil
	}
	now := time.Now()
	selected, ok := w.currentIdleRecoveryPolicy()
	if !now.Before(r.deadline) || w.session.Actor() != r.owner || !ok || selected != r.policy {
		w.idleRootRecovery = nil
		return false, pgexec.AwaitingFact, nil
	}
	if now.Before(r.nextRead) {
		return false, pgexec.AwaitingFact, nil
	}
	r.nextRead = now.Add(r.policy.interval)
	readCtx, cancel := context.WithDeadline(ctx, r.deadline)
	defer cancel()
	snapshot, err := w.session.store.Load(readCtx)
	if err != nil {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	if !snapshot.Dispatchable() || !r.matches(snapshot.State()) || w.resourceOwner == nil ||
		w.client.Pending() != nil || w.client.PendingLFCAllocation() != nil || w.resourceOwner.client.Pending() != nil {
		w.idleRootRecovery = nil
		return false, pgexec.AwaitingFact, nil
	}
	if open, close := w.client.PendingAdmission(); open != nil || close != nil {
		return false, pgexec.AwaitingFact, nil
	}
	if _, err := w.readIdleRoot(readCtx, snapshot); err != nil {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	// Consume the selection before any native write. From this point onward,
	// ordinary observation must reconcile the exact durable original reopen.
	w.idleRootRecovery = nil
	selection := control.CoordinationCommand{Action: control.CoordinationRecoverServiceLifecycle, Selector: r.selector}
	ctx = w.scopeServiceRecoveryLease(readCtx, selection, snapshot)
	progress, err := w.recoverServiceLifecycle(ctx, r.selector)
	if err != nil {
		klog.InfoS("DSGA same-owner idle Root recovery awaiting original proof", "vm_uid", r.instance.VMUID,
			"owner_epoch", r.owner.Epoch, "outcome", progress, "source_type", idleServiceFailureType(err))
		return true, progress, errors.Join(ErrServiceSafety, err)
	}
	klog.InfoS("DSGA same-owner idle Root recovery evaluated", "vm_uid", r.instance.VMUID,
		"owner_epoch", r.owner.Epoch, "outcome", progress)
	return true, progress, nil
}
