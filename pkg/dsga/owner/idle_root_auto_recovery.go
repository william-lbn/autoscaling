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
	owner              journal.Owner
	instance           control.Instance
	selector           string
	policy             idleRecoveryPolicy
	selectedAt         time.Time
	closeSequence      control.Uint64
	nextRead           time.Time
	deadline           time.Time
	completionDeadline time.Time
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

func (r *idleRootRecovery) originalClose(m journal.Model) bool {
	c := m.ServiceClosure
	if c == nil || m.Active != nil || m.MigrationBlocksResources() || m.PGInstance == nil || *m.PGInstance != r.instance || m.Owner != r.owner ||
		c.Origin != r.owner || c.Reason != "idle_source_unconfirmed" || c.SuspensionOperation != "" ||
		c.Original != nil || c.Continuation != nil || c.Reopen != nil || c.Rearm != nil || c.RearmContinuation != nil {
		return false
	}
	return c.CommandSHA256 == r.selector && c.Request.Instance == r.instance && !c.Request.Open
}

func (r *idleRootRecovery) awaitingOriginalClose(m journal.Model) bool {
	return r.originalClose(m) && m.ServiceClosure.Phase == journal.Unconfirmed && m.ServiceClosure.Receipt == nil
}

func (r *idleRootRecovery) matches(m journal.Model) bool {
	c := m.ServiceClosure
	return r.originalClose(m) && c.Phase == journal.Settled && c.Receipt != nil && c.Receipt.Confirms() && !c.Receipt.Observed.AdmissionOpen
}

// 只借用原策略的采样节奏。v3 固定内存只配置缓存策略，不能为恢复
// 注入第二个内存策略。策略被替换、停止或有提案待决时丢弃本地选择。
type idleRecoveryPolicy struct {
	memory     *automaticMemory
	cache      *automaticCache
	interval   time.Duration
	gap        time.Duration
	request    time.Duration
	generation control.Uint64
	digest     string
}

func (w *PGWorker) currentIdleRecoveryPolicy() (idleRecoveryPolicy, bool) {
	var interval, gap uint
	var request time.Duration
	if w.suspensionOperation != "" || w.runtimeStatus != nil && (w.runtimeStatus.State != "applied" ||
		w.runtimeStatus.AppliedGeneration != w.runtimeStatus.DesiredGeneration ||
		w.runtimeStatus.AppliedSHA256 != w.runtimeStatus.DesiredSHA256) {
		return idleRecoveryPolicy{}, false
	}
	switch {
	case w.automatic != nil && w.cacheAutomatic == nil && w.automatic.pending == nil:
		c := w.automatic.config
		request = time.Duration(c.RequestDeadlineSeconds) * time.Second
		interval, gap = c.SampleIntervalSeconds, c.MaximumSampleGapSeconds
	case w.automatic == nil && w.cacheAutomatic != nil && !w.pendingAutomaticCache() &&
		w.cacheAutomatic.engine != nil && w.cacheAllocationSource != nil && w.qualification != nil &&
		w.cacheAllocationSource.Claim != w.qualification.Claim:
		c := w.cacheAutomatic.config.Policy
		request = time.Duration(w.cacheAutomatic.config.RequestDeadlineSeconds) * time.Second
		interval, gap = c.SampleIntervalSeconds, c.MaximumSampleGapSeconds
	default:
		return idleRecoveryPolicy{}, false
	}
	if interval == 0 || interval >= gap || request <= time.Duration(interval)*time.Second {
		return idleRecoveryPolicy{}, false
	}
	p := idleRecoveryPolicy{memory: w.automatic, cache: w.cacheAutomatic, interval: time.Duration(interval) * time.Second, gap: time.Duration(gap) * time.Second, request: request}
	if w.runtimeStatus != nil {
		p.generation, p.digest = w.runtimeStatus.AppliedGeneration, w.runtimeStatus.AppliedSHA256
	}
	return p, true
}

// 只记录未进入恢复审计的选择终止。已执行的尝试沿用原 timingFields，
// 不从日志推断关闭生效、曾经重开或 SQL 可用。日志不含 selector、调用错误或租约。
func (r *idleRootRecovery) logSelectionStop(reason string, observed time.Time) {
	switch reason {
	case "close_ack_outside_window", "first_window_elapsed", "owner_changed",
		"policy_unavailable", "policy_changed", "snapshot_not_dispatchable",
		"original_close_not_confirmed", "resource_owner_missing", "pending_command", "suspension_selected":
	default:
		reason = "unclassified"
	}
	elapsed := int64(-1)
	if !r.selectedAt.IsZero() && !observed.Before(r.selectedAt) {
		elapsed = observed.Sub(r.selectedAt).Nanoseconds()
	}
	a := idleRecoveryAttempt{selection: r, lifecycleStage: "before_recovery", reopenStage: "selection"}
	klog.InfoS("DSGA idle Root recovery selection stopped", append([]any{
		"reason", reason, "owner_epoch", r.owner.Epoch, "selection_elapsed_ns", elapsed,
	}, a.timingFields()...)...)
}

// 返回值只供关闭路径退出时记录。冻结原 CAS 返回时刻，不把发送耗时计入该判定。
func (w *PGWorker) rememberIdleRootRecovery(m journal.Model, err error, closeStarted time.Time) func() {
	selected, ok := w.currentIdleRecoveryPolicy()
	if !ok || w.idleServiceDiagnostic == nil || m.ServiceClosure == nil || m.PGInstance == nil ||
		w.client.AdmissionPolicy() != control.AdmissionPolicyEnforcedBudget ||
		!transientIdleRootResponse(w.idleServiceDiagnostic.Stage(), err) {
		return nil
	}
	ack := time.Now()
	deadline, eligible := idleRootRecoveryReadDeadline(closeStarted, ack, selected)
	// Reuse the original qualified automatic policy's configured cadence and
	// sample gap. No timer can extend the exact closed Owner's authority.
	r := &idleRootRecovery{
		owner: m.Owner, instance: *m.PGInstance, selector: m.ServiceClosure.CommandSHA256,
		selectedAt: closeStarted, closeSequence: m.ServiceClosure.StartedSequence,
		policy: selected, nextRead: closeStarted.Add(selected.interval),
		deadline:           deadline,
		completionDeadline: closeStarted.Add(selected.request),
	}
	if !eligible {
		w.idleRootRecovery = nil
		return func() { r.logSelectionStop("close_ack_outside_window", ack) }
	}
	w.idleRootRecovery = r
	return nil
}

func idleRootRecoveryReadDeadline(start, acknowledged time.Time, p idleRecoveryPolicy) (time.Time, bool) {
	end := start.Add(min(p.gap, p.request))
	return end, !start.IsZero() && !acknowledged.Before(start) && acknowledged.Before(end)
}
func (w *PGWorker) advanceIdleRootRecovery(ctx context.Context) (bool, pgexec.Progress, error) {
	r := w.idleRootRecovery
	if r == nil {
		return false, pgexec.AwaitingFact, nil
	}
	now := time.Now()
	selected, ok := w.currentIdleRecoveryPolicy()
	// 保持原短路顺序。多个条件同时不满足时只报告第一个阻断点。
	stopSelection := func(reason string, at time.Time) (bool, pgexec.Progress, error) {
		w.idleRootRecovery = nil
		r.logSelectionStop(reason, at)
		return false, pgexec.AwaitingFact, nil
	}
	switch {
	case !now.Before(r.deadline):
		return stopSelection("first_window_elapsed", now)
	case w.session.Actor() != r.owner:
		return stopSelection("owner_changed", now)
	case !ok:
		return stopSelection("policy_unavailable", now)
	case selected != r.policy:
		return stopSelection("policy_changed", now)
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
	if snapshot.Dispatchable() && r.awaitingOriginalClose(snapshot.State()) {
		// Let ordinary reconciliation query the existing close, without
		// granting eligibility to reopen or extending either deadline.
		return false, pgexec.AwaitingFact, nil
	}
	switch {
	case !snapshot.Dispatchable():
		return stopSelection("snapshot_not_dispatchable", time.Now())
	case !r.matches(snapshot.State()):
		return stopSelection("original_close_not_confirmed", time.Now())
	case w.resourceOwner == nil:
		return stopSelection("resource_owner_missing", time.Now())
	case w.client.Pending() != nil || w.client.PendingLFCAllocation() != nil || w.resourceOwner.client.Pending() != nil:
		return stopSelection("pending_command", time.Now())
	}
	if open, close := w.client.PendingAdmission(); open != nil || close != nil {
		return false, pgexec.AwaitingFact, nil
	}
	// The source audit before the WAL intent is the first read. A separate
	// probe would duplicate the most expensive operation and cannot authorize
	// reopening. Both clocks start at the original closure, never on retry.
	attempt := &idleRecoveryAttempt{selection: r}
	workCtx, stop := context.WithDeadline(ctx, r.completionDeadline)
	defer stop()
	w.idleRootRecovery = nil
	selection := control.CoordinationCommand{Action: control.CoordinationRecoverServiceLifecycle, Selector: r.selector}
	workCtx = w.scopeServiceRecoveryLease(workCtx, selection, snapshot)
	progress, err := w.recoverServiceLifecycleSelected(workCtx, r.selector, attempt)
	if err != nil {
		// Only the first direct Root GET can mark this attempt as read-only.
		// No write, low-floor Fence or lost CAS response can reach this branch.
		if attempt.retryRead && readCtx.Err() == nil && w.idleSelectionCurrent(r, snapshot) {
			w.idleRootRecovery = r
			klog.InfoS("DSGA idle Root audit deferred before reopening", "vm_uid", r.instance.VMUID, "owner_epoch", r.owner.Epoch, "remaining_ms", time.Until(r.deadline).Milliseconds())
		}
		klog.InfoS("DSGA same-owner idle Root recovery awaiting original proof", append([]any{"vm_uid", r.instance.VMUID,
			"owner_epoch", r.owner.Epoch, "outcome", progress, "source_type", idleServiceFailureType(err)}, attempt.timingFields()...)...)
		return true, progress, errors.Join(ErrServiceSafety, err)
	}
	klog.InfoS("DSGA same-owner idle Root recovery evaluated", append([]any{"vm_uid", r.instance.VMUID,
		"owner_epoch", r.owner.Epoch, "outcome", progress}, attempt.timingFields()...)...)
	return true, progress, nil
}

// idleRecoveryAttempt exists only during this serialized call. Neither a
// historical diagnostic nor a later journal read can restore write authority.
type idleRecoveryAttempt struct {
	selection      *idleRootRecovery
	retryRead      bool
	lifecycleStage serviceLifecycleStage
	reopenStage    string

	// Diagnostic bounds only. These never grant or extend a write.
	intentStarted, intentConfirmed, verifiedAt time.Time
	recordedSequence                           control.Uint64
	readbackAccepted                           bool
}

type idleRecoveryAuditKey struct{}

func (w *PGWorker) idleSelectionCurrent(r *idleRootRecovery, s *journal.Snapshot) bool {
	policy, ok := w.currentIdleRecoveryPolicy()
	if !ok || r.policy != policy || !time.Now().Before(r.deadline) ||
		!s.Dispatchable() || w.session.Actor() != r.owner || !r.matches(s.State()) ||
		w.client.AdmissionPolicy() != control.AdmissionPolicyEnforcedBudget ||
		w.resourceOwner == nil || w.client.Pending() != nil || w.client.PendingLFCAllocation() != nil ||
		w.resourceOwner.client.Pending() != nil {
		return false
	}
	open, close := w.client.PendingAdmission()
	return open == nil && close == nil
}

func retryIdleRootAudit(ctx context.Context, stage string, err error) bool {
	if ctx.Err() != nil || (stage != "root_state_read" && stage != "root_process_read") {
		return false
	}
	if transientIdleRootResponse(stage, err) {
		return true
	}
	// This is a direct GET failure inside an already selected closed service.
	// A transport failure alone still cannot nominate a new closure.
	e, ok := err.(*resourceguard.ClientError)
	return ok && e != nil && e.Code == "transport_unconfirmed"
}

// Fresh read before the first intent. Do not mutate the policy while the
// serialized recovery is in progress or reuse the periodic selection cache.
func (w *PGWorker) confirmIdleRuntime(ctx context.Context, r *idleRootRecovery) bool {
	if ctx.Err() != nil || r == nil || w.suspensionOperation != "" {
		return false
	}
	st := w.runtimeStatus
	if w.runtimeReader == nil {
		return st == nil && r.policy.generation == 0 && r.policy.digest == ""
	}
	if st == nil || st.State != "applied" || st.DesiredGeneration != st.AppliedGeneration ||
		st.DesiredSHA256 != st.AppliedSHA256 || st.AppliedGeneration != r.policy.generation ||
		st.AppliedSHA256 != r.policy.digest || w.session == nil {
		return false
	}
	selected, err := w.runtimeReader(ctx)
	return err == nil && ctx.Err() == nil && selected != nil && selected.Validate() == nil &&
		selected.Namespace == w.session.binding.Namespace && selected.Name == w.session.binding.Name &&
		selected.Incarnation == w.session.binding.Incarnation && selected.Instance == r.instance &&
		selected.SuspensionOperation == "" && selected.Generation == r.policy.generation && selected.Digest() == r.policy.digest
}
