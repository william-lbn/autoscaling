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

func (w *PGWorker) rememberIdleRootRecovery(m journal.Model, err error) {
	if w.automatic == nil || w.idleServiceDiagnostic == nil || m.ServiceClosure == nil || m.PGInstance == nil ||
		w.client.AdmissionPolicy() != control.AdmissionPolicyEnforcedBudget ||
		!transientIdleRootResponse(w.idleServiceDiagnostic.Stage(), err) {
		return
	}
	now := time.Now()
	// Reuse the original qualified automatic policy's configured cadence and
	// sample gap. No timer can extend the exact closed Owner's authority.
	w.idleRootRecovery = &idleRootRecovery{
		owner: m.Owner, instance: *m.PGInstance, selector: m.ServiceClosure.CommandSHA256,
		nextRead: now.Add(time.Duration(w.automatic.config.SampleIntervalSeconds) * time.Second),
		deadline: now.Add(time.Duration(w.automatic.config.MaximumSampleGapSeconds) * time.Second),
	}
}

func (w *PGWorker) advanceIdleRootRecovery(ctx context.Context) (bool, pgexec.Progress, error) {
	r := w.idleRootRecovery
	if r == nil {
		return false, pgexec.AwaitingFact, nil
	}
	now := time.Now()
	if !now.Before(r.deadline) || w.session.Actor() != r.owner || w.suspensionOperation != "" || w.automatic == nil {
		w.idleRootRecovery = nil
		return false, pgexec.AwaitingFact, nil
	}
	if now.Before(r.nextRead) {
		return false, pgexec.AwaitingFact, nil
	}
	r.nextRead = now.Add(time.Duration(w.automatic.config.SampleIntervalSeconds) * time.Second)
	readCtx, cancel := context.WithDeadline(ctx, r.deadline)
	defer cancel()
	snapshot, err := w.session.store.Load(readCtx)
	if err != nil {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	if !snapshot.Dispatchable() || !r.matches(snapshot.State()) || w.resourceOwner == nil ||
		w.client.Pending() != nil || w.resourceOwner.client.Pending() != nil {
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
