package budget

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"math"
	"reflect"
)

// NormalAllocationOrigin is frozen by the original Owner from its authenticated
// Root/PG readers before Begin. It is not an RPC budget input or a second ledger.
// The first profile deliberately retains the old zero-Huge-pool Source family.
// Nonzero pools require a distinct complete physical-facts family, not a cast.
type NormalAllocationOrigin struct {
	ProtocolVersion   uint32                        `json:"protocol_version"`
	Before            RootAggregate                 `json:"before"`
	FirstRootRevision control.Uint64                `json:"first_root_revision"`
	Fence             control.FenceResponse         `json:"issuer_fence"`
	Provider          control.ProviderCostResponse  `json:"provider"`
	LFC               control.LFCAllocationResponse `json:"lfc"`
}

func AllocationRootLimits(a RootAggregate) resourceguard.Limits {
	if a.Held == nil {
		l := a.Bootstrap.Limits
		l.HugePools = append([]resourceguard.HugePool(nil), l.HugePools...)
		return l
	}
	c := a.Held
	return resourceguard.Limits{MemoryMaxBytes: c.MemoryMaxBytes, PidsMaxTasks: c.PidsMaxTasks, SystemMemoryMaxBytes: c.SystemMemoryMaxBytes, AddressSpaceMaxBytes: c.AddressSpaceMaxBytes, OutsideUpperBytes: c.OutsideUpperBytes, HugePools: append([]resourceguard.HugePool(nil), c.HugePools...)}
}

func (p AllocationPlan) validateAllocationFamily() error {
	t := p.Transition
	if p.ProtocolVersion == 1 {
		if p.Scope != "retained_parent_normal" || !p.HoldCompleteParent || p.NormalOrigin != nil || t.From.NormalPartition != nil || t.To.NormalPartition != nil {
			return fmt.Errorf("legacy allocation retains the complete original parent")
		}
		return nil
	}
	n := p.NormalOrigin
	if p.ProtocolVersion != 2 || p.Scope != "exact_normal_partition" || p.HoldCompleteParent || n == nil || n.ProtocolVersion != 3 || t.From.NormalPartition == nil || t.To.NormalPartition == nil ||
		t.From.Buffers == t.To.Buffers || t.From.NormalPartition.Validate() != nil || t.To.NormalPartition.Validate() != nil || !sameNormalAllocationSource(*t.From.NormalPartition, *t.To.NormalPartition) ||
		t.From.NormalPartition.ForceUpperBytes != t.To.NormalPartition.ForceUpperBytes || t.From.NormalPartition.CounterGapBytes != t.To.NormalPartition.CounterGapBytes ||
		n.Before.Validate() != nil || n.Before.Identity != p.Resource || !reflect.DeepEqual(AllocationRootLimits(n.Before), t.From.Limits) || n.FirstRootRevision == 0 || n.FirstRootRevision >= control.Uint64(math.MaxUint64) {
		return fmt.Errorf("exact allocation needs the same original partition3, Root birth and complete baseline")
	}
	if n.Before.Held != nil && n.FirstRootRevision <= n.Before.Held.Revision {
		return fmt.Errorf("exact allocation Root revision did not advance")
	}
	private := t.From.NormalPartition.PrivateMemoryMaxBytes
	if t.To.NormalPartition.PrivateMemoryMaxBytes > private {
		private = t.To.NormalPartition.PrivateMemoryMaxBytes
	}
	arrays := t.From.ArrayNormalUpperBytes
	if t.To.ArrayNormalUpperBytes > arrays {
		arrays = t.To.ArrayNormalUpperBytes
	}
	total := uint64(0)
	for _, v := range []control.Uint64{private, arrays, t.From.NormalPartition.ForceUpperBytes, t.From.NormalPartition.CounterGapBytes} {
		if uint64(v) > math.MaxInt64-total {
			return fmt.Errorf("allocation full peak overflows")
		}
		total += uint64(v)
	}
	if total > uint64(t.PeakLimits.MemoryMaxBytes) {
		return fmt.Errorf("allocation peak omits simultaneous original P/A/F/counter")
	}
	for _, l := range []resourceguard.Limits{t.From.Limits, t.To.Limits, t.PeakLimits} {
		for _, h := range l.HugePools {
			if h.Pages != 0 {
				return fmt.Errorf("normal allocation cannot borrow nonzero Huge Source qualification")
			}
		}
	}
	q := p.Request
	if n.Fence.ValidateFor(control.FenceRequest{ProtocolVersion: 1, Instance: q.Key.Instance, IssuerEpoch: q.Key.IssuerEpoch}, q.Key.Instance) != nil || n.Fence.Disposition != control.Fenced ||
		n.Provider.ValidateFor(q.Key.Instance) != nil || !n.Provider.Supported || n.Provider.Observed == nil || n.Provider.Cost == nil || !reflect.DeepEqual(*n.Provider.Observed, n.Fence.Observed) ||
		n.Fence.Observed.CapacityGeneration != q.ExpectedCapacityGeneration || n.Fence.Observed.IssuerFloorEpoch != q.Key.IssuerEpoch || n.Fence.Observed.HighBuffers != t.From.Buffers || n.Fence.Observed.LowBuffers != t.From.Buffers ||
		q.TargetBuffers < n.Provider.Cost.MinimumBuffers || n.LFC.ValidateFor(q.Key.Instance) != nil || n.LFC.Disposition != "observed" || n.LFC.Requested != nil || n.LFC.Phase == "unconfirmed" ||
		n.LFC.Observed.CapacityGeneration != q.ExpectedCapacityGeneration || n.LFC.Observed.IssuerFloorEpoch != q.Key.IssuerEpoch || n.LFC.Observed.SharedLimitBytes != t.From.LFCLimitBytes ||
		n.LFC.Observed.LFCGeneration != p.ExpectedLFCGeneration || n.LFC.Observed.LFCSequence != p.ExpectedLFCSequence || !n.LFC.Observed.Controlled || n.LFC.Observed.PrewarmActive ||
		!n.LFC.Observed.SynchronousTrackingComplete || n.LFC.Observed.SynchronousOperations != 0 || n.LFC.Observed.SynchronousIOScopes != 0 ||
		n.LFC.Observed.MaxBytes != p.LFCMaximumBytes || n.LFC.Observed.ChunkBytes != p.LFCGranuleBytes {
		return fmt.Errorf("exact allocation lost original PG/LFC/provider baseline")
	}
	for _, f := range n.Provider.Cost.Arrays {
		if f.Provider != "normal" {
			return fmt.Errorf("normal allocation provider is not the original zero-pool family")
		}
	}
	for _, a := range n.Fence.Observed.Arrays {
		if a.AllocationUnknown {
			return fmt.Errorf("exact allocation baseline allocation unknown")
		}
	}
	if n.Fence.Observed.Operation != nil && n.Fence.Observed.Operation.Phase == control.Preparing {
		return fmt.Errorf("exact allocation baseline PG writer active")
	}
	return nil
}

func (p AllocationPlan) RootQuotaCommand(settle bool) (resourceguard.Command, error) {
	var c resourceguard.Command
	if p.Validate() != nil || p.ProtocolVersion != 2 {
		return c, fmt.Errorf("no original exact normal allocation")
	}
	n := p.NormalOrigin
	l := p.Transition.PeakLimits
	revision := n.FirstRootRevision
	if settle {
		l = p.Transition.To.Limits
		revision++
	}
	c = resourceguard.Command{ProtocolVersion: 1, Identity: p.Resource, IssuerEpoch: p.Request.Key.IssuerEpoch, Revision: revision, BudgetCommitmentID: p.Request.BudgetCommitmentID,
		PostmasterPID: n.Before.Birth.PostmasterPID, PostmasterStartTicks: n.Before.Birth.PostmasterStartTicks,
		MemoryMaxBytes: l.MemoryMaxBytes, PidsMaxTasks: l.PidsMaxTasks, SystemMemoryMaxBytes: l.SystemMemoryMaxBytes, AddressSpaceMaxBytes: l.AddressSpaceMaxBytes, OutsideUpperBytes: l.OutsideUpperBytes, HugePools: append([]resourceguard.HugePool(nil), l.HugePools...)}
	return c, c.Validate()
}

// This target fact is used solely to reserve the whole peak before either native
// effect. It is never sent as a native allocation command. Actual LFC execution
// retains its separate before/after original ordinal and observed generations.
func (p AllocationPlan) ReserveNormalEnvelope(ordinal control.Uint64) (resourceguard.NormalQuotaEnvelope, error) {
	var v resourceguard.NormalQuotaEnvelope
	c, e := p.RootQuotaCommand(false)
	if e != nil {
		return v, e
	}
	request, e := p.LFCRequest(ordinal, false, p.Request.ExpectedCapacityGeneration, nil)
	if e != nil {
		return v, e
	}
	request.ToLimitBytes = p.Transition.To.LFCLimitBytes
	if request.Validate() != nil {
		return v, fmt.Errorf("invalid original peak target")
	}
	n := p.NormalOrigin
	v = resourceguard.NormalQuotaEnvelope{ProtocolVersion: 3, Phase: "cache-reserve-peak", Command: c, PGRequest: p.Request, PGFence: n.Fence,
		CacheQuota: &resourceguard.NormalCacheQuotaContext{ProtocolVersion: 3, LFCRequest: request, LFCObserved: n.LFC, Provider: n.Provider}}
	raw, e := json.Marshal(v)
	if e != nil {
		return resourceguard.NormalQuotaEnvelope{}, e
	}
	var frozen resourceguard.NormalQuotaEnvelope
	if e = json.Unmarshal(raw, &frozen); e != nil {
		return resourceguard.NormalQuotaEnvelope{}, e
	}
	return frozen, frozen.Validate()
}

func (p AllocationPlan) MatchNormalQuota(v resourceguard.NormalQuotaEnvelope, e resourceguard.NormalQuotaEvidence) error {
	if p.Validate() != nil || p.ProtocolVersion != 2 || e.ValidateFor(v) != nil || v.PGRequest != p.Request || v.CacheQuota == nil {
		return fmt.Errorf("allocation PAN evidence lost original plan")
	}
	settle := v.Phase == "cache-settle-exact"
	c, err := p.RootQuotaCommand(settle)
	hash, he := p.SHA256()
	if err != nil || he != nil || !reflect.DeepEqual(c, v.Command) || v.CacheQuota.LFCRequest.AllocationPlanSHA256 != hash {
		return fmt.Errorf("allocation PAN command changed original Root revision or plan")
	}
	if settle {
		return p.Transition.To.MatchNormalQuota(v, e)
	}
	if v.Phase != "cache-reserve-peak" || e.CacheQuota == nil {
		return fmt.Errorf("allocation PAN phase unknown")
	}
	a, b, f := p.Transition.From, p.Transition.To, e.CacheQuota
	private := a.NormalPartition.PrivateMemoryMaxBytes
	if b.NormalPartition.PrivateMemoryMaxBytes > private {
		private = b.NormalPartition.PrivateMemoryMaxBytes
	}
	arrays := a.ArrayNormalUpperBytes
	if b.ArrayNormalUpperBytes > arrays {
		arrays = b.ArrayNormalUpperBytes
	}
	n := a.NormalPartition
	if f.PrivateBaseFloorBytes != n.PrivateBaseFloorBytes || f.PrivateMemoryMaxBytes != private || f.ArraysMemoryMaxBytes != arrays || f.ForceUpperBytes != n.ForceUpperBytes || f.CounterGapBytes != n.CounterGapBytes ||
		f.SourceSHA256 != n.SourceSHA256 || f.SplitIntentSHA256 != n.SplitIntentSHA256 || f.SplitCompletionSHA256 != n.SplitCompletionSHA256 {
		return fmt.Errorf("allocation peak differs from complete original P/A/F/counter Source")
	}
	return nil
}
