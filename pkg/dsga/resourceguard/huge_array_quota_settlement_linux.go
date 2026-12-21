//go:build linux

package resourceguard

import (
	"errors"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// The PG arrays are charged to the original HugeTLB pool. The normal A cap
// retains the helper reserve. Only the authenticated two-step writer may change the pool.
func (g *Guard) checkHugeQuotaArraysLocked(r *record, source nativeBirthSourceBinding, v NormalQuotaEnvelope, mapping arrayRegistryWireRequest, normalArrays control.Uint64, progress *hugeQuotaProgress) error {
	if r.Bootstrap == nil || r.Bootstrap.GuestPagePool == nil || v.ProtocolVersion == 3 ||
		normalArrays == 0 || normalArrays < source.Policy.ArrayHelperReserveBytes {
		return errors.Join(ErrUnknown, fmt.Errorf("original independent HugeTLB and helper budget unavailable"))
	}
	limits := hugeQuotaHeld(r)
	policy := source.Policy.ArrayProvider
	target := v.PGRequest.TargetBuffers
	var actual Evidence
	var err error
	if progress == nil {
		if !reflect.DeepEqual(v.Command.HugePools, limits.HugePools) {
			return errors.Join(ErrUnknown, fmt.Errorf("normal budget transaction cannot change the committed HugeTLB pool"))
		}
		actual, err = g.kernel.ReadBounds(r.Identity, limits)
		if err != nil || actual.matchesLimits(r.Identity, limits) != nil {
			return errors.Join(ErrUnknown, err)
		}
	} else {
		limits = v.Command.limits()
		if err = checkHugeTransitionGeometry(v, source, mapping, progress); err != nil {
			return errors.Join(ErrUnknown, err)
		}
		actual = progress.observed.Actual
	}
	if err := policy.validateBudget(target, source.Policy.ElementBytes, limits); err != nil {
		return errors.Join(ErrUnknown, err)
	}
	if actual.HugeArrayPools == nil ||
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
			if progress != nil && progress.observed.Step == 1 {
				return checkHugeShrinkingMidpoint(h, total, progress.transition.Original, limits)
			}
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
	return hugeQuotaReleasedCounters(h, prefixBytes)
}

// 缩容第一步只降低两个 cgroup 上限，整池暂时仍保持原值。只在这一个精确
// 中间态核对两套上限和占用。常规结算继续要求上限与物理整池完全一致。
func checkHugeShrinkingMidpoint(h HugeArrayHstateEvidence, prefixBytes uint64, old, target Limits) error {
	i, e := hugeQuotaPhysicalIndex(old, target)
	if e != nil || h.PageSizeKB != 2048 || h.PoolPages != old.HugePools[i].Pages || h.SurplusPages != 0 ||
		h.PoolPages <= target.HugePools[i].Pages || h.MaxBytes != target.HugePools[i].Pages<<21 ||
		h.ReservedMaxBytes != h.MaxBytes || h.validateMigrationPool() != nil || h.Migration.Inflight != 0 ||
		h.CurrentBytes%(2<<20) != 0 || h.ReservedCurrentBytes%(2<<20) != 0 {
		return ErrUnknown
	}
	return hugeQuotaReleasedCounters(h, prefixBytes)
}

func hugeQuotaReleasedCounters(h HugeArrayHstateEvidence, prefixBytes uint64) error {
	page := uint64(h.PageSizeKB) * 1024
	usedOrReserved, err := hugetlbSysfsUsedReservedPages(uint64(h.PoolPages), uint64(h.SurplusPages), uint64(h.FreePages), uint64(h.ReservedPages))
	if err != nil || prefixBytes == 0 || prefixBytes%page != 0 || prefixBytes > uint64(h.MaxBytes) ||
		uint64(h.CurrentBytes) > prefixBytes || uint64(h.ReservedCurrentBytes) > prefixBytes || usedOrReserved > prefixBytes/page {
		return errors.Join(ErrUnknown, err, fmt.Errorf("original HugeTLB tail retains a charge or reservation"))
	}
	return nil
}

// 只放行同一个 NativeBirth 的四条原映射。目标页数由四个分别向上对齐的
// 数组得出，不能合并取整、挪用普通页预算或额外扩大池。
func checkHugeTransitionGeometry(v NormalQuotaEnvelope, source nativeBirthSourceBinding, mapping arrayRegistryWireRequest, x *hugeQuotaProgress) error {
	if x == nil || x.transition == nil || x.transition.PolicySHA256 != source.PolicySHA256 ||
		!hugeQuotaStepAllowed(x.count, x.observed.Step) {
		return ErrUnknown
	}
	old, target := x.transition.Original, v.Command.limits()
	i, e := hugeQuotaPhysicalIndex(old, target)
	if e != nil || old.HugePools[i].Pages == 0 || target.HugePools[i].Pages == 0 {
		return ErrUnknown
	}
	grow := old.HugePools[i].Pages < target.HugePools[i].Pages
	if grow && (v.ProtocolVersion != 1 || v.Phase != "pre-grow" || v.PGRequest.Kind != control.Grow) ||
		!grow && (!v.releasedShrink() || v.PGResponse == nil || v.PGRequest.Kind != control.Shrink) {
		return ErrUnknown
	}
	p := source.Policy.ArrayProvider
	need, e := p.requiredBytes(v.PGRequest.TargetBuffers, source.Policy.ElementBytes)
	if e != nil || p.PageBytes[0] != 2<<20 || need != uint64(target.HugePools[i].Pages)<<21 {
		return ErrUnknown
	}
	for j, span := range mapping.Ranges {
		if span.Page != uint64(p.PageBytes[j]) || span.Element != source.Policy.ElementBytes[j] ||
			(uint64(v.PGRequest.TargetBuffers)*span.Element+span.Page-1)&^(span.Page-1) > span.Mapped {
			return ErrUnknown
		}
	}
	return nil
}
