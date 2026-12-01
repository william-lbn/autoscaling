package resourceguard

import (
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"reflect"
)

// One atomic line from the running kernel's migration-pool ABI for this hstate.
// The raw counters also preserve admissions, returns and refusals across samples.
type guestHugeInflightHstate struct {
	PageSizeKB control.Uint64 `json:"page_size_kb"`
	PoolABI    string         `json:"original_pool_abi"`
}

func (f normalInflightSourceFacts) guestHugePhysicalPools() ([]HugePool, uint64, error) {
	if !f.Build.HugeMigrationPoolOnly() {
		if !f.HugeStatesZero || f.GuestHugeHstates != nil {
			return nil, 0, fmt.Errorf("legacy inflight requires original zero HugeTLB pools")
		}
		return nil, 0, nil
	}
	if f.HugeStatesZero || len(f.GuestHugeHstates) == 0 || len(f.GuestHugeHstates) > 32 {
		return nil, 0, fmt.Errorf("B3 original HugeTLB hstate inventory required")
	}
	pools := make([]HugePool, 0, len(f.GuestHugeHstates))
	var previous control.Uint64
	var total uint64
	for _, state := range f.GuestHugeHstates {
		if state.PageSizeKB <= previous || len(state.PoolABI) > 256 {
			return nil, 0, fmt.Errorf("invalid original HugeTLB hstate inventory")
		}
		previous = state.PageSizeKB
		h := HugeArrayHstateEvidence{PageSizeKB: state.PageSizeKB}
		if err := decodeHugeMigrationPool(state.PoolABI, &h); err != nil {
			return nil, 0, err
		}
		if h.Migration.Inflight != 0 {
			return nil, 0, fmt.Errorf("HugeTLB migration still in flight")
		}
		page, err := normalInflightMultiply(uint64(state.PageSizeKB), 1024)
		if err != nil {
			return nil, 0, err
		}
		occupied, err := normalInflightMultiply(page, uint64(h.PoolPages))
		if err != nil {
			return nil, 0, err
		}
		total, err = normalInflightSum(total, occupied)
		if err != nil {
			return nil, 0, err
		}
		pools = append(pools, HugePool{PageSizeKB: state.PageSizeKB, Pages: h.PoolPages})
	}
	return pools, total, nil
}

func (f normalInflightSourceFacts) matchOriginalGuestHugeLimits(l Limits) error {
	pools, _, err := f.guestHugePhysicalPools()
	if err != nil {
		return err
	}
	if f.Build.HugeMigrationPoolOnly() && !reflect.DeepEqual(pools, l.HugePools) {
		return fmt.Errorf("original Root hstate limits differ from observed physical pools")
	}
	return nil
}
