//go:build linux

package resourceguard

import (
	"errors"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// The PG arrays are charged to the original HugeTLB pool. The normal A cap
// retains the helper reserve. This path never releases the pool itself.
func (g *Guard) checkHugeQuotaArraysLocked(r *record, source nativeBirthSourceBinding, v NormalQuotaEnvelope, mapping arrayRegistryWireRequest, normalArrays control.Uint64) error {
	if r.Bootstrap == nil || r.Bootstrap.GuestPagePool == nil || v.ProtocolVersion == 3 ||
		normalArrays == 0 || normalArrays < source.Policy.ArrayHelperReserveBytes {
		return errors.Join(ErrUnknown, fmt.Errorf("original independent HugeTLB and helper budget unavailable"))
	}
	limits := r.Bootstrap.Original.Limits
	if r.Held != nil {
		limits = r.Held.limits()
	}
	if !reflect.DeepEqual(v.Command.HugePools, limits.HugePools) {
		return errors.Join(ErrUnknown, fmt.Errorf("normal budget transaction cannot change the committed HugeTLB pool"))
	}
	policy := source.Policy.ArrayProvider
	target := v.PGRequest.TargetBuffers
	if err := policy.validateBudget(target, source.Policy.ElementBytes, limits); err != nil {
		return errors.Join(ErrUnknown, err)
	}
	actual, err := g.kernel.ReadBounds(r.Identity, limits)
	if err != nil || actual.matchesLimits(r.Identity, limits) != nil || actual.HugeArrayPools == nil ||
		actual.HugeArrayPools.PolicySHA256 != source.PolicySHA256 ||
		actual.HugeArrayPools.PostgresGID != policy.HugetlbShmGroupGID ||
		r.Bootstrap.GuestPagePool.Policy.ResourceSourceSHA256 != source.Policy.ResourceSourceSHA256 {
		return errors.Join(ErrUnknown, err, fmt.Errorf("original HugeTLB quota or pool readback unconfirmed"))
	}
	for _, h := range actual.HugeArrayPools.Pools {
		if err := h.validateMigrationPool(); err != nil {
			return errors.Join(ErrUnknown, err)
		}
	}
	if v.Phase == "pre-grow" {
		return nil
	}
	if !v.releasedShrink() || v.PGResponse == nil {
		return errors.Join(ErrUnknown, fmt.Errorf("original HugeTLB decrease lacks the original committed PG receipt"))
	}
	var total uint64
	for i, array := range v.PGResponse.Observed.Arrays {
		span := mapping.Ranges[i]
		if span.Page != uint64(policy.PageBytes[i]) || span.Element != source.Policy.ElementBytes[i] {
			return errors.Join(ErrUnknown, fmt.Errorf("released array geometry differs from original HugeTLB source"))
		}
		bound, err := normalQuotaReleasedArrayUpper(array, span, uint64(target))
		if err != nil {
			return errors.Join(ErrUnknown, err)
		}
		total, err = normalInflightSum(total, bound)
		if err != nil {
			return errors.Join(ErrUnknown, err)
		}
	}
	for _, h := range actual.HugeArrayPools.Pools {
		if uint64(h.PageSizeKB) == uint64(policy.PageBytes[0])/1024 {
			return checkHugeQuotaReleasedPrefix(h, total)
		}
	}
	return errors.Join(ErrUnknown, fmt.Errorf("original HugeTLB decrease hstate unavailable"))
}

func checkHugeQuotaReleasedPrefix(h HugeArrayHstateEvidence, prefixBytes uint64) error {
	if err := h.validateMigrationPool(); err != nil || h.Migration.Inflight != 0 {
		return errors.Join(ErrUnknown, err, fmt.Errorf("original HugeTLB migration still holds a temporary pool charge"))
	}
	if _, err := hugeArrayHeadroom(h); err != nil {
		return errors.Join(ErrUnknown, err)
	}
	page := uint64(h.PageSizeKB) * 1024
	usedOrReserved, err := hugetlbSysfsUsedReservedPages(uint64(h.PoolPages), uint64(h.SurplusPages), uint64(h.FreePages), uint64(h.ReservedPages))
	if err != nil || prefixBytes == 0 || prefixBytes%page != 0 || prefixBytes > uint64(h.MaxBytes) ||
		uint64(h.CurrentBytes) > prefixBytes || uint64(h.ReservedCurrentBytes) > prefixBytes || usedOrReserved > prefixBytes/page {
		return errors.Join(ErrUnknown, err, fmt.Errorf("original HugeTLB tail retains a charge or reservation"))
	}
	return nil
}
