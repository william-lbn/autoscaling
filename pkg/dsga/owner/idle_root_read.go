package owner

import (
	"context"
	"net/http"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"k8s.io/klog/v2"
)

type idleRootFacts struct {
	// Attribute this GET to the requesting Owner. These diagnostic labels
	// never authenticate the peer or replace the original snapshot checks.
	vmUID                string
	ownerEpoch, pgBootID control.Uint64
	view                 resourceguard.View
	process              resourceguard.ProcessIdentity
	stage                string
}

func (f *idleRootFacts) logIdentity() []any {
	if f.vmUID == "" || f.ownerEpoch == 0 || f.pgBootID == 0 {
		return nil
	}
	return []any{"vm_uid", f.vmUID, "owner_epoch", f.ownerEpoch, "pg_boot_id", f.pgBootID}
}

func (w *PGWorker) readIdleRoot(ctx context.Context, original *journal.Snapshot) (idleRootFacts, error) {
	read := func(ctx context.Context) (facts idleRootFacts, err error) {
		if w.client != nil {
			instance, epoch := w.Binding()
			facts.vmUID, facts.ownerEpoch, facts.pgBootID = instance.VMUID, epoch, instance.PGBootID
		}
		facts.stage = "root_state_read"
		facts.view, err = w.resourceOwner.client.InspectState(ctx)
		if err != nil {
			return
		}
		facts.stage = "root_limits"
		if _, err = facts.view.ConfirmedLimits(); err != nil {
			return
		}
		facts.stage = "root_process_read"
		facts.process, err = w.resourceOwner.client.InspectProcess(ctx)
		return
	}
	if attempt, ok := ctx.Value(idleRecoveryAuditKey{}).(*idleRecoveryAttempt); ok {
		// A closed service cannot use the open-service retry predicate below.
		// Classify the exact GET failure before it can be wrapped in a joined error.
		facts, err := read(ctx)
		attempt.retryRead = retryIdleRootAudit(ctx, facts.stage, err)
		return facts, err
	}
	return reobserveIdleRoot(ctx, read, func(ctx context.Context) error {
		m := original.State()
		if !original.Dispatchable() || m.Owner != w.session.Actor() || m.Active != nil || m.ServiceClosure != nil || m.MigrationBlocksResources() || m.PGInstance == nil || m.ResourceIdentity == nil || w.client.Pending() != nil || w.resourceOwner.client.Pending() != nil {
			return ErrServiceSafety
		}
		if open, close := w.client.PendingAdmission(); open != nil || close != nil {
			return ErrServiceSafety
		}
		if _, _, err := idleServiceBound(m); err != nil {
			return err
		}
		if err := w.checkAuditedAuthority(ctx, original); err != nil {
			return err
		}
		if w.client.AdmissionPolicy() == control.AdmissionPolicyEnforcedBudget {
			return nil
		}
		fact, err := w.observeAdmissionLease(ctx)
		if err != nil {
			return err
		}
		instance, epoch := w.Binding()
		if fact.Expired {
			return errNativeAdmissionExpired
		}
		if !fact.Armed || fact.LeaseEpoch != epoch || fact.Observed.Instance != instance || fact.Observed.IssuerFloorEpoch != epoch || !fact.Observed.AdmissionOpen {
			return ErrServiceSafety
		}
		return nil
	})
}

// Only repeat the two authenticated GETs. An interrupted state response or a new
// credential cannot authorize a write, renewal or reopening. The caller still
// checks the original process, floor, Runner, physical limits and paid budget.
func reobserveIdleRoot(ctx context.Context, read func(context.Context) (idleRootFacts, error), current func(context.Context) error) (idleRootFacts, error) {
	start := time.Now()
	facts, err := read(ctx)
	if err == nil {
		return facts, nil
	}
	bounded, cancel := context.WithDeadline(ctx, start.Add(14*time.Second))
	defer cancel()
	for attempt := 1; ; attempt++ {
		failure, ok := err.(*resourceguard.ClientError)
		if !ok || failure.Code != "response_unconfirmed" || (facts.stage != "root_state_read" && facts.stage != "root_process_read") {
			return facts, err
		}
		status := failure.HTTPStatus
		klog.InfoS("DSGA idle Root read unconfirmed", append([]any{"source_stage", facts.stage, "http_status", status, "response_part", failure.ResponsePart(), "attempt", attempt}, facts.logIdentity()...)...)
		switch status {
		case http.StatusUnauthorized, http.StatusBadGateway, http.StatusServiceUnavailable, http.StatusGatewayTimeout:
		case http.StatusOK:
			if failure.ResponsePart() != "body_read" {
				return facts, err
			}
		default:
			return facts, err
		}
		if attempt >= 7 || bounded.Err() != nil {
			return facts, err
		}
		if e := current(bounded); e != nil {
			return facts, e
		}
		select {
		case <-bounded.Done():
			return facts, err
		case <-time.After(2 * time.Second):
		}
		if e := current(bounded); e != nil {
			return facts, e
		}
		facts, err = read(bounded)
		if err == nil {
			if e := current(bounded); e != nil {
				return facts, e
			}
			klog.InfoS("DSGA idle Root read confirmed", append([]any{"attempt", attempt + 1}, facts.logIdentity()...)...)
			return facts, nil
		}
	}
}
