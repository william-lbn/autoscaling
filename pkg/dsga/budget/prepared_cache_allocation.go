package budget

import (
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"math"
	"reflect"
)

// This is a projection of the already frozen original Plan, not an independent
// capacity authority. Production consumers compare it to that same Plan.
// Limits in Prepared are final; the independently frozen peak stays paid until
// both native effects and the original Root settle are actually confirmed.
type PreparedCacheAllocation struct {
	ProtocolVersion      uint32               `json:"protocol_version"`
	AllocationPlanSHA256 string               `json:"allocation_plan_sha256"`
	PeakLimits           resourceguard.Limits `json:"peak_limits"`
}

func (p Prepared) validateCachePreparationFamily() error {
	x := p.CacheAllocation
	if p.NormalQuotaProtocolVersion != 3 {
		if x != nil {
			return fmt.Errorf("legacy prepared budget cannot contain cache context")
		}
		return nil
	}
	if x == nil || x.ProtocolVersion != 3 || !validDigest(x.AllocationPlanSHA256) || x.PeakLimits.Validate() != nil || x.PeakLimits.MemoryMaxBytes < p.Limits.MemoryMaxBytes || p.NormalQuotaFence == nil {
		return fmt.Errorf("cache preparation lacks original full peak")
	}
	other := x.PeakLimits
	other.MemoryMaxBytes = p.Limits.MemoryMaxBytes
	if !reflect.DeepEqual(other, p.Limits) {
		return fmt.Errorf("cache preparation changed another paid domain")
	}
	return nil
}

func (p Prepared) MatchAllocationPlan(plan AllocationPlan) error {
	if plan.Validate() != nil || p.ValidateFor(plan.Request, plan.Resource) != nil {
		return fmt.Errorf("prepared allocation has no complete original plan")
	}
	if plan.ProtocolVersion == 1 {
		if p.CacheAllocation != nil || !reflect.DeepEqual(p.Limits, plan.Transition.PeakLimits) {
			return fmt.Errorf("legacy allocation lost retained parent")
		}
		return nil
	}
	hash, e := plan.SHA256()
	if e != nil || p.NormalQuotaProtocolVersion != 3 || p.CacheAllocation == nil || p.CacheAllocation.AllocationPlanSHA256 != hash || !reflect.DeepEqual(p.CacheAllocation.PeakLimits, plan.Transition.PeakLimits) ||
		!reflect.DeepEqual(p.Limits, plan.Transition.To.Limits) || p.VMBeforeMemoryBytes != plan.Transition.Parent.VMMemoryBytes || !reflect.DeepEqual(*p.NormalQuotaFence, plan.NormalOrigin.Fence) || !reflect.DeepEqual(p.Shared.Observed, plan.NormalOrigin.Fence.Observed) {
		return fmt.Errorf("prepared allocation differs from original full Source, peak or native baseline")
	}
	return nil
}

func (p Prepared) validateAllocationFinalCurrent(latest control.SharedCostResponse, epoch control.Uint64) error {
	q, s := p.Request, latest.Observed
	op := s.Operation
	hash, e := q.ContextSHA256()
	if p.NormalQuotaProtocolVersion != 3 || p.validateCachePreparationFamily() != nil || e != nil || op == nil || op.Key != q.Key || op.Kind != q.Kind || op.Phase != control.Committed || op.ContextSHA256 != hash || op.TargetBuffers != q.TargetBuffers || op.ExpectedCapacityGeneration != q.ExpectedCapacityGeneration || q.ExpectedCapacityGeneration == control.Uint64(math.MaxUint64) ||
		s.CapacityGeneration != q.ExpectedCapacityGeneration+1 || s.LowBuffers != q.TargetBuffers || s.HighBuffers != q.TargetBuffers || s.IssuerFloorEpoch != epoch {
		return fmt.Errorf("cache final native capacity is not the original committed operation")
	}
	if q.Kind == control.Shrink {
		for _, a := range s.Arrays {
			v := a.Provider
			if a.ReleaseState != control.ReleaseVerified || a.ReleaseKey == nil || *a.ReleaseKey != q.Key || a.ReleaseCapacityGeneration != s.CapacityGeneration || !v.HasResult || v.AllocationMayBePartial || v.ReleaseMayBePartial || v.SystemErrno != 0 || v.ValidateReleasedTail() != nil {
				return fmt.Errorf("cache original array physical tail is unconfirmed")
			}
		}
	}
	return nil
}
