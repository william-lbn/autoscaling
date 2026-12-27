package owner

import (
	"context"
	"errors"
	"fmt"
	"math"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/policy"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
	"k8s.io/klog/v2"
)

// CacheDiagnostic follows a single serial owner tick, including failures
// before EvaluateObserved. Never retain request bodies, native errors or SQL.
type CacheDiagnostic struct {
	Stage      string
	Failed     bool
	Sample     policy.CacheSample
	Evaluation policy.CacheEvaluation
}

func (w *PGWorker) cacheStage(stage string) {
	if w.cacheDiagnostic != nil {
		w.cacheDiagnostic.Stage = stage
	}
}

type automaticCache struct {
	config  runtimeselection.CachePolicySelection
	engine  *policy.CacheEngine
	next    time.Time
	pending *cachePolicyProposal
}

type cachePolicyProposal struct {
	request control.Request
	choice  control.CacheAllocationChoice
}

func (w *PGWorker) pendingAutomaticCache() bool {
	return w.cacheAutomatic != nil && w.cacheAutomatic.pending != nil
}

func (w *PGWorker) advanceAutomaticCache(ctx context.Context, selectNew bool) (progress pgexec.Progress, failure error) {
	if err := w.session.Check(ctx); err != nil {
		return pgexec.AwaitingFact, err
	}
	callCtx, cancel := w.session.coupledContext(ctx)
	defer cancel()
	d := w.cacheAutomatic
	now := time.Now()
	if d.pending == nil && (!selectNew || now.Before(d.next)) {
		return pgexec.Idle, nil
	}
	w.cacheDiagnostic = &CacheDiagnostic{Stage: "journal"}
	// A later lease renewal can fail in the same tick. Only classify a
	// tick error as a cache failure when this call actually returned one.
	defer func(observation *CacheDiagnostic) { observation.Failed = failure != nil }(w.cacheDiagnostic)
	d.next = now.Add(time.Duration(d.config.Policy.SampleIntervalSeconds) * time.Second)
	snapshot, err := w.session.store.Load(callCtx)
	if err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrPolicyObservation, err)
	}
	model := snapshot.State()
	if model.Owner != w.session.Actor() || !snapshot.Dispatchable() {
		return pgexec.AwaitingFact, ErrLeadershipLost
	}
	if d.pending == nil {
		w.cacheStage("identity")
		sample, memory, err := w.sampleAutomaticCache(callCtx, snapshot, d.config)
		if err != nil {
			d.engine.Reset()
			return pgexec.AwaitingFact, errors.Join(ErrPolicyObservation, err)
		}
		w.cacheStage("evaluation")
		edge, selected, evaluation, err := d.engine.EvaluateObserved(time.Now(), sample)
		w.cacheDiagnostic.Sample, w.cacheDiagnostic.Evaluation = sample, evaluation
		if err != nil {
			return pgexec.AwaitingFact, errors.Join(ErrPolicyObservation, err)
		}
		if !selected {
			return pgexec.Idle, nil
		}
		w.cacheStage("qualification")
		proposal, err := w.qualifyAutomaticCacheProposal(callCtx, model, sample, memory, edge)
		if err != nil {
			d.engine.Reset()
			return pgexec.AwaitingFact, errors.Join(ErrPolicyObservation, err)
		}
		d.pending = &proposal
	}
	w.cacheStage("resolve")
	return w.resolveCachePolicyProposal(callCtx, snapshot, d)
}

func (w *PGWorker) resolveCachePolicyProposal(ctx context.Context, snapshot *journal.Snapshot, d *automaticCache) (pgexec.Progress, error) {
	p := *d.pending
	model := snapshot.State()
	if disposition := model.Lookup(p.request); disposition != journal.Stale {
		d.pending = nil
		if disposition == journal.Replayed || disposition == journal.Accepted {
			d.engine.Accepted(time.Now())
		} else {
			d.engine.Reset()
		}
		return pgexec.Reconciled, nil
	}
	if model.Active != nil {
		return w.Advance(ctx)
	}
	millis := time.Now().UnixMilli()
	if millis <= 0 {
		return pgexec.AwaitingFact, ErrPolicyObservation
	}
	if control.Uint64(millis) >= p.request.DeadlineUnixMillis {
		// This CAS only resolves the original unknown Begin delivery. It never
		// acknowledges a PG, Root or LFC effect or changes the original budget.
		if _, err := w.session.store.FenceUnacceptedBegin(ctx, snapshot, w.session.Actor(), p.request, uint64(millis)); err != nil {
			return pgexec.AwaitingFact, errors.Join(ErrPolicyObservation, err)
		}
		d.pending = nil
		d.engine.Reset()
		return pgexec.Reconciled, nil
	}
	if model.ServiceClosure != nil {
		return w.Advance(ctx)
	}
	_, disposition, err := w.beginCacheAllocation(ctx, p.request, p.choice)
	if err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrPolicyObservation, err)
	}
	if disposition != journal.Accepted && disposition != journal.Replayed {
		return pgexec.AwaitingFact, ErrPolicyObservation
	}
	d.pending = nil
	d.engine.Accepted(time.Now())
	klog.InfoS("DSGA fixed-cache strategy accepted", "vm_uid", p.request.Key.Instance.VMUID, "owner_epoch",
		p.request.Key.IssuerEpoch, "revision", p.request.Key.Revision, "from", p.choice.FromAllocationID,
		"to", p.choice.ToAllocationID, "kind", p.request.Kind)
	return pgexec.Recorded, nil
}

func (w *PGWorker) qualifyAutomaticCacheProposal(ctx context.Context, m journal.Model, sample policy.CacheSample,
	memory control.Uint64, edge policy.CacheEdge,
) (cachePolicyProposal, error) {
	var p cachePolicyProposal
	claims, err := w.cacheClaims()
	if err != nil {
		return p, err
	}
	transition, err := claims.AllocationIDs(ctx, *w.cacheAllocationSource, edge.From, edge.To)
	if err != nil || transition.Base != *w.qualification || transition.To.NormalPartition == nil ||
		transition.From.VMMemoryBytes != memory || transition.To.VMMemoryBytes != memory ||
		transition.From.Buffers != sample.Current.SharedBuffers || transition.From.LFCLimitBytes != sample.Current.LFCLimitBytes {
		return p, fmt.Errorf("cache strategy edge lacks an exact original physical qualification")
	}
	for _, target := range w.cacheAutomatic.config.Policy.Targets {
		if target.ID == edge.To && (target.SharedBuffers != transition.To.Buffers || target.LFCLimitBytes != transition.To.LFCLimitBytes) {
			return p, fmt.Errorf("cache policy and immutable target vectors differ")
		}
	}
	id, err := control.NewOperationID()
	if err != nil {
		return p, err
	}
	revision := control.Uint64(1)
	if m.HighWater != nil && m.HighWater.IssuerEpoch == m.Owner.Epoch {
		if m.HighWater.Revision == math.MaxUint64 {
			return p, fmt.Errorf("original cache operation revision exhausted")
		}
		revision = m.HighWater.Revision + 1
	}
	kind := control.Grow
	if transition.To.Buffers < transition.From.Buffers {
		kind = control.Shrink
	}
	deadline := time.Now().Add(time.Duration(w.cacheAutomatic.config.RequestDeadlineSeconds) * time.Second).UnixMilli()
	if deadline <= 0 {
		return p, fmt.Errorf("invalid cache operation wall clock")
	}
	p.request = control.Request{ProtocolVersion: 1, Key: control.Key{Instance: sample.Instance,
		IssuerEpoch: m.Owner.Epoch, Revision: revision, OperationID: id}, Kind: kind,
		ExpectedCapacityGeneration: sample.CapacityGeneration, TargetBuffers: transition.To.Buffers,
		TargetVMMemoryBytes: memory, BudgetCommitmentID: fmt.Sprintf("cache-%016x%016x", id.High, id.Low),
		DeadlineUnixMillis: control.Uint64(deadline)}
	p.choice = control.CacheAllocationChoice{Scope: "exact_normal_partition", FromAllocationID: edge.From, ToAllocationID: edge.To}
	return p, p.request.Validate()
}

func (w *PGWorker) sampleAutomaticCache(ctx context.Context, snapshot *journal.Snapshot,
	cfg runtimeselection.CachePolicySelection,
) (policy.CacheSample, control.Uint64, error) {
	var sample policy.CacheSample
	model, vm := snapshot.State(), snapshot.VirtualMachine()
	instance, epoch := w.Binding()
	if w.cacheAllocationSource == nil || w.qualification == nil || w.resourceOwner == nil || model.PGInstance == nil ||
		*model.PGInstance != instance || model.ResourceIdentity == nil || model.Active != nil || model.ServiceClosure != nil ||
		model.MigrationBlocksResources() || w.suspensionOperation != "" || w.client.Pending() != nil ||
		w.client.PendingLFCAllocation() != nil || w.resourceOwner.client.Pending() != nil ||
		vm.Spec.Guest.MemorySlots.Min != vm.Spec.Guest.MemorySlots.Max || vm.Status.MemorySize == nil {
		return sample, 0, fmt.Errorf("fixed-cache strategy requires an idle bound VM and no original unknown")
	}
	if open, close := w.client.PendingAdmission(); open != nil || close != nil {
		return sample, 0, fmt.Errorf("fixed-cache strategy cannot cross admission uncertainty")
	}
	memory, exact := vm.Status.MemorySize.AsInt64()
	if !exact || memory <= 0 {
		return sample, 0, fmt.Errorf("fixed-cache strategy requires exact actual capacity")
	}
	w.cacheStage("root")
	view, err := w.resourceOwner.client.InspectState(ctx)
	if err != nil {
		return sample, 0, err
	}
	limits, err := view.ConfirmedLimits()
	if err != nil || !w.resourceOwner.client.CacheQuotaEnabled() || view.Identity != *model.ResourceIdentity ||
		view.IssuerFloorEpoch != epoch || view.Birth == nil {
		return sample, 0, fmt.Errorf("fixed-cache strategy lacks original capacity and normal limits")
	}
	w.cacheStage("pg")
	work, err := w.client.WorkState(ctx)
	if err != nil {
		return sample, 0, err
	}
	pg := work.Observed
	w.cacheStage("lfc")
	lfc, err := w.client.LFCAllocationState(ctx)
	if err != nil {
		return sample, 0, err
	}
	if pg.Instance != instance || pg.IssuerFloorEpoch != epoch || pg.LowBuffers != pg.HighBuffers ||
		pg.Operation != nil && pg.Operation.Phase == control.Preparing ||
		lfc.Observed.CapacityGeneration != pg.CapacityGeneration || lfc.Observed.IssuerFloorEpoch != epoch ||
		lfc.Phase == "unconfirmed" || !lfc.Observed.Controlled || lfc.Observed.PrewarmActive {
		return sample, 0, fmt.Errorf("fixed-cache strategy lacks stable original PG and LFC vectors")
	}
	for _, array := range pg.Arrays {
		if array.AllocationUnknown {
			return sample, 0, fmt.Errorf("fixed-cache strategy cannot cross unknown PG arrays")
		}
	}
	for _, target := range cfg.Policy.Targets {
		if target.SharedBuffers == pg.HighBuffers && target.LFCLimitBytes == lfc.Observed.SharedLimitBytes {
			sample.Current = target
			break
		}
	}
	w.cacheStage("demand")
	demand, err := w.client.LogicalDemandObservation(ctx)
	if err != nil {
		return sample, 0, err
	}
	w.cacheStage("demand_identity")
	if _, err := demand.WorkingSetPages(instance, cfg.TenantID, cfg.TimelineID, time.Now(),
		time.Duration(cfg.Policy.MaximumSampleGapSeconds)*time.Second); err != nil {
		return sample, 0, err
	}
	window := demand.Sample.Demand.Windows[0]
	block := uint64(demand.Sample.Demand.BlockBytes)
	sample.At, sample.Instance = time.UnixMicro(int64(demand.Sample.SampledAtUnixMicros)), instance
	sample.CapacityGeneration = pg.CapacityGeneration
	w.cacheStage("lfc_binding")
	if err := sample.BindLFC(lfc, epoch); err != nil {
		return sample, 0, err
	}
	sample.SharedDemandBytes, sample.MissedSharedWorkBytes = control.Uint64(window.SharedHitPages*block), control.Uint64(window.SharedMissPages*block)
	sample.NormalCurrent, sample.NormalMax, sample.AdmissionOpen = view.Actual.MemoryCurrentBytes, limits.MemoryMaxBytes, pg.AdmissionOpen
	sample.WorkIdle = work.ClientProcesses == 0 || view.OnlineShrinkProtocolVersion == 1 &&
		work.ClientProcesses == work.IdleClients && work.RetainedTransactions == 0
	w.cacheStage("journal_recheck")
	latest, err := w.session.store.Load(ctx)
	if err != nil {
		return sample, 0, err
	}
	if latest.ResourceVersion() != snapshot.ResourceVersion() || latest.State().Owner != model.Owner || !latest.Dispatchable() {
		return sample, 0, fmt.Errorf("fixed-cache original journal changed during observation")
	}
	return sample, control.Uint64(memory), nil
}
