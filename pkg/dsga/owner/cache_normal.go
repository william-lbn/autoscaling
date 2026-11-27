package owner

import (
	"context"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"reflect"
)

func (w *PGWorker) freezeNormalAllocationOrigin(ctx context.Context, p *budget.AllocationPlan) error {
	if p == nil || w.resourceOwner == nil || w.client.Pending() != nil || w.client.PendingLFCAllocation() != nil {
		return resourceguard.ErrUnknown
	}
	root := w.resourceOwner.client
	view, err := root.InspectState(ctx)
	if err != nil {
		return err
	}
	if !root.CacheQuotaEnabled() || root.Pending() != nil || root.NormalQuotaPending() != nil || root.ArrayAuthorityPending() != nil || root.PendingHeldRepair() != nil {
		return resourceguard.ErrUnknown
	}
	limits, err := view.ConfirmedLimits()
	if err != nil {
		return err
	}
	if view.Identity != p.Resource || view.IssuerFloorEpoch != w.session.Actor().Epoch || !reflect.DeepEqual(limits, p.Transition.From.Limits) || view.Birth == nil {
		return fmt.Errorf("allocation original Root differs from source vector")
	}
	process, err := root.InspectProcess(ctx)
	if err != nil {
		return err
	}
	if process != *view.Birth {
		return fmt.Errorf("allocation original Root process changed")
	}
	before, err := budget.RootAggregateFromView(view)
	if err != nil {
		return err
	}
	revision, err := view.NextRevision()
	if err != nil {
		return err
	}
	fence, err := w.client.Fence(ctx, control.FenceRequest{ProtocolVersion: 1, Instance: p.Request.Key.Instance, IssuerEpoch: w.session.Actor().Epoch})
	if err != nil {
		return err
	}
	provider, err := w.client.ProviderCost(ctx)
	if err != nil {
		return err
	}
	lfc, err := w.client.LFCAllocationState(ctx)
	if err != nil {
		return err
	}
	p.ProtocolVersion = 2
	p.Scope = "exact_normal_partition"
	p.HoldCompleteParent = false
	p.ExpectedLFCGeneration = lfc.Observed.LFCGeneration
	p.ExpectedLFCSequence = lfc.Observed.LFCSequence
	p.LFCMaximumBytes = lfc.Observed.MaxBytes
	p.LFCGranuleBytes = lfc.Observed.ChunkBytes
	p.NormalOrigin = &budget.NormalAllocationOrigin{ProtocolVersion: 3, Before: before, FirstRootRevision: revision, Fence: fence, Provider: provider, LFC: lfc}
	return p.Validate()
}

func (w *PGWorker) cacheAllocationRootMatches(s *journal.Snapshot, p budget.AllocationPlan, view resourceguard.View, limits resourceguard.Limits, active bool) error {
	if p.ProtocolVersion == 1 {
		if !reflect.DeepEqual(limits, p.Transition.PeakLimits) {
			return fmt.Errorf("retained cache parent changed")
		}
		return nil
	}
	if p.Validate() != nil || p.NormalOrigin == nil {
		return fmt.Errorf("normal allocation origin missing")
	}
	actual, e := budget.RootAggregateFromView(view)
	if e != nil {
		return e
	}
	if !active || s == nil || s.State().Active == nil || s.State().Active.AllocationPlan == nil {
		if reflect.DeepEqual(actual, p.NormalOrigin.Before) {
			return nil
		}
		return fmt.Errorf("normal allocation original baseline changed")
	}
	var latest *journal.Step
	for _, step := range s.State().Active.Steps {
		if (step.Action != journal.ReserveCacheNormal && step.Action != journal.SettleCacheNormal) || step.Phase == journal.Planned {
			continue
		}
		value := step
		latest = &value
	}
	if latest == nil {
		if reflect.DeepEqual(actual, p.NormalOrigin.Before) {
			return nil
		}
		return fmt.Errorf("normal allocation original baseline changed before peak")
	}
	original, e := s.State().Active.NormalCacheCommand(*latest)
	if e != nil {
		return e
	}
	if view.Held != nil && view.Original != nil && view.Applied && reflect.DeepEqual(*view.Held, original.Command) && reflect.DeepEqual(*view.Original, original.Command) && view.Actual.ValidateFor(original.Command) == nil {
		return nil
	}
	return fmt.Errorf("normal allocation Root is not original baseline, peak or exact settle")
}

func cacheNormalPrepared(op *journal.Operation, id resourceguard.Identity) (budget.Prepared, error) {
	var p budget.Prepared
	if op == nil || op.AllocationPlan == nil || op.AllocationPlan.ProtocolVersion != 2 {
		return p, fmt.Errorf("no exact original allocation")
	}
	for _, s := range op.Steps {
		if s.Action == journal.PrepareBudget {
			if s.Phase != journal.Settled || s.Observation == nil || s.Observation.Result != journal.Completed || json.Unmarshal(s.Observation.Data, &p) != nil || p.MatchAllocationPlan(*op.AllocationPlan) != nil {
				return p, fmt.Errorf("normal allocation full peak was not prepared")
			}
			return p, nil
		}
	}
	return p, fmt.Errorf("normal allocation original preparation absent")
}

func (w *PGWorker) cacheNormalSettleEnvelope(ctx context.Context, op *journal.Operation, step journal.Step) (resourceguard.NormalQuotaEnvelope, error) {
	var v resourceguard.NormalQuotaEnvelope
	p := op.AllocationPlan
	if p == nil || p.ProtocolVersion != 2 {
		return v, fmt.Errorf("no original exact normal plan")
	}
	c, err := p.RootQuotaCommand(true)
	if err != nil {
		return v, err
	}
	var lfcStep *journal.Step
	var pg *control.ControlResponse
	for i := range op.Steps {
		s := &op.Steps[i]
		if s.Ordinal >= step.Ordinal {
			break
		}
		if s.Action == journal.RepartitionLFCAfter {
			lfcStep = s
		}
		if s.Action == journal.ResizePG && op.Request.Kind == control.Grow || s.Action == journal.ReleasePG && op.Request.Kind == control.Shrink {
			var audit struct {
				ProtocolVersion uint32                  `json:"protocol_version"`
				Fence           control.FenceResponse   `json:"issuer_fence"`
				Response        control.ControlResponse `json:"response"`
			}
			if s.Phase != journal.Settled || s.Observation == nil || s.Observation.Result != journal.Completed || control.UnmarshalObject(s.Observation.Data, &audit) != nil || audit.ProtocolVersion != 1 {
				return v, fmt.Errorf("normal settle original PG completion unknown")
			}
			pg = &audit.Response
		}
	}
	if lfcStep == nil || pg == nil || lfcStep.Phase != journal.Settled || lfcStep.Observation == nil || lfcStep.Observation.Result != journal.Completed {
		return v, fmt.Errorf("normal settle native predecessors incomplete")
	}
	lfcRequest, err := op.LFCCommand(*lfcStep)
	if err != nil {
		return v, err
	}
	lfc, err := w.client.LFCAllocationStatus(ctx, lfcRequest)
	if err != nil {
		return v, err
	}
	provider, err := w.client.ProviderCost(ctx)
	if err != nil {
		return v, err
	}
	v = resourceguard.NormalQuotaEnvelope{ProtocolVersion: 3, Phase: "cache-settle-exact", Command: c, PGRequest: op.Request, PGFence: p.NormalOrigin.Fence, PGResponse: pg,
		CacheQuota: &resourceguard.NormalCacheQuotaContext{ProtocolVersion: 3, LFCRequest: lfcRequest, LFCObserved: lfc, Provider: provider}}
	if err = v.Validate(); err != nil {
		return v, err
	}
	body, err := json.Marshal(v)
	if err != nil {
		return v, err
	}
	copy := step
	copy.Command = body
	return op.NormalCacheCommand(copy)
}

// A possible effect always retains its exact original command. Ordinary advance
// only observes an unknown; replay or durability repair remains an explicit
// original-key management choice. No timeout, RSS sample or missing file refunds.
func (w *PGWorker) advanceCacheNormal(ctx context.Context, s *journal.Snapshot, step journal.Step) (pgexec.Progress, error) {
	if err := w.session.Check(ctx); err != nil {
		return pgexec.AwaitingFact, err
	}
	op := s.State().Active
	if op == nil || op.AllocationPlan == nil || op.AllocationPlan.ProtocolVersion != 2 || w.resourceOwner == nil {
		return pgexec.AwaitingFact, fmt.Errorf("PAN original owner context absent")
	}
	if step.Phase == journal.Planned && (op.AbortRequested || op.Origin != w.session.Actor()) {
		return pgexec.ExternalStep, nil
	}
	prepared, err := cacheNormalPrepared(op, op.AllocationPlan.Resource)
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	claims, err := w.cacheClaims()
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	if err = claims.CheckOutside(ctx, prepared); err != nil {
		return pgexec.AwaitingFact, err
	}
	root := w.resourceOwner.client
	var envelope resourceguard.NormalQuotaEnvelope
	if step.Phase == journal.Planned {
		if _, err = w.auditCacheAllocation(ctx, s, *op.AllocationPlan, true); err != nil {
			return pgexec.AwaitingFact, err
		}
		if root.Pending() != nil || root.NormalQuotaPending() != nil || root.ArrayAuthorityPending() != nil || root.PendingHeldRepair() != nil {
			return pgexec.AwaitingFact, resourceguard.ErrUnknown
		}
		if step.Action == journal.ReserveCacheNormal {
			envelope, err = op.AllocationPlan.ReserveNormalEnvelope(step.Ordinal)
		} else {
			envelope, err = w.cacheNormalSettleEnvelope(ctx, op, step)
		}
		if err != nil {
			return pgexec.AwaitingFact, err
		}
		body, err := json.Marshal(envelope)
		if err != nil {
			return pgexec.AwaitingFact, err
		}
		var dispatch *journal.Dispatch
		s, dispatch, err = w.session.store.Start(ctx, s, w.session.Actor(), op.Request.Key, step.Action, op.Request.Key.Instance.ComputeInstanceID, body)
		if err != nil {
			return pgexec.AwaitingFact, err
		}
		if dispatch == nil {
			return pgexec.AwaitingFact, fmt.Errorf("PAN original dispatch was not acknowledged")
		}
		step = dispatch.Step
	} else {
		envelope, err = op.NormalCacheCommand(step)
		if err != nil {
			return pgexec.AwaitingFact, err
		}
		if err = root.RetainNormalQuota(envelope); err != nil {
			return pgexec.AwaitingFact, err
		}
	}
	var fact resourceguard.NormalQuotaEvidence
	// The pre-call phase, rather than receipt visibility, selects the only first
	// Apply. A saved dispatch never crosses this edge again in ordinary advance.
	if step.Phase == journal.Unconfirmed && len(step.Command) > 0 {
		original := s.State().Active
		wasPlanned := false
		for _, before := range op.Steps {
			if before.Ordinal == step.Ordinal {
				wasPlanned = before.Phase == journal.Planned
			}
		}
		if original == nil {
			return pgexec.AwaitingFact, resourceguard.ErrUnknown
		}
		if wasPlanned {
			fact, err = root.ApplyNormalQuota(ctx, envelope)
		} else {
			fact, err = root.ObserveNormalQuota(ctx, envelope)
		}
	} else {
		return pgexec.AwaitingFact, fmt.Errorf("PAN step is not an original unknown dispatch")
	}
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	if err = op.AllocationPlan.MatchNormalQuota(envelope, fact); err != nil {
		return pgexec.AwaitingFact, err
	}
	if _, err = w.auditCacheAllocation(ctx, s, *op.AllocationPlan, true); err != nil {
		return pgexec.AwaitingFact, err
	}
	if err = claims.CheckOutside(ctx, prepared); err != nil {
		return pgexec.AwaitingFact, err
	}
	data, err := json.Marshal(fact)
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	_, err = w.session.store.Record(ctx, s, w.session.Actor(), op.Request.Key, journal.Observation{Key: op.Request.Key, RequestSHA256: op.RequestSHA256, CommandSHA256: step.CommandSHA256, Ordinal: step.Ordinal, Action: step.Action, Result: journal.Completed, SourceID: step.TargetID, Data: data})
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	return pgexec.Recorded, nil
}
