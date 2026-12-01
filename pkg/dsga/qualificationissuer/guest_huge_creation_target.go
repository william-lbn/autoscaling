package qualificationissuer

import (
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"slices"
)

// GuestHugeCreationTarget projects the declared SKU onto the immutable
// creation bounds. Actual usable RAM and measured normal minimum are checked
// by the issuer after the original VM exists.
func (q QualifiedIntent) GuestHugeCreationTarget(original resourceguard.Limits) (resourceguard.Limits, error) {
	var zero resourceguard.Limits
	if original.Validate() != nil || q.validateHugeIntent(3) != nil || len(q.HugePools) != len(original.HugePools) {
		return zero, fmt.Errorf("complete original pool and SKU ceilings required")
	}
	positive := false
	for i, p := range original.HugePools {
		positive = positive || p.Pages > 0
		if q.HugePools[i].PageSizeKB != p.PageSizeKB || q.HugePools[i].Pages > p.Pages {
			return zero, fmt.Errorf("SKU hstate differs from original Guest ceiling")
		}
	}
	if !positive {
		return zero, fmt.Errorf("original B3 pool ceiling missing")
	}
	target := original
	target.MemoryMaxBytes = q.NormalMemoryMaxBytes
	target.HugePools = slices.Clone(q.HugePools)
	bytes, err := target.TotalUpperBytes()
	if err != nil || bytes > uint64(q.VMMemoryBytes) {
		return zero, fmt.Errorf("full Guest target exceeds SKU memory")
	}
	return target, nil
}
