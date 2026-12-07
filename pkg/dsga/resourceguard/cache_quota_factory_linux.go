//go:build linux

package resourceguard

import (
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
)

func normalCacheQuotaPrivateTarget(v NormalQuotaEnvelope, p NormalSplitTopologyPolicy, before NormalSplitTopologySnapshot) (control.Uint64, *normalSplitCacheQuotaOriginal, error) {
	if before.Private == nil {
		return 0, nil, ErrUnknown
	}
	if v.ProtocolVersion != 3 {
		if p.ProtocolVersion == 5 {
			return 0, nil, fmt.Errorf("cache policy5 requires original PAN v3 transaction")
		}
		return before.Private.MemoryMaxBytes, nil, nil
	}
	if p.ProtocolVersion != 5 || p.validate() != nil || v.CacheQuota == nil || normalCacheQuotaValidate(v) != nil {
		return 0, nil, fmt.Errorf("PAN lacks original trusted policy5 and complete native context")
	}
	x := v.CacheQuota
	// Cache字段专指本原LFC数据目标，不再包含SB/固定main/数组helper/预热reserve。
	// 原P0已含固定main和PG/worker常驻基线、静态PG预热reserve；逐项只计一次。
	if uint64(p.PrivateBaseFloorBytes) > math.MaxInt64-uint64(x.LFCRequest.ToLimitBytes)-(64<<10-1) {
		return 0, nil, fmt.Errorf("PAN private target overflow")
	}
	target := (uint64(p.PrivateBaseFloorBytes) + uint64(x.LFCRequest.ToLimitBytes) + (64 << 10) - 1) &^ uint64((64<<10)-1)
	phase := "settle-exact"
	if v.Phase == "cache-reserve-peak" {
		phase = "reserve-peak"
		if target < uint64(before.Private.MemoryMaxBytes) {
			target = uint64(before.Private.MemoryMaxBytes)
		}
	} else if v.Phase == CacheCancelBeforePGRetainParentPhase {
		phase = "cancel-before-pg-retain-parent"
		if before.Parent.MemoryMaxBytes != v.Command.MemoryMaxBytes || target > uint64(before.Private.MemoryMaxBytes) {
			return 0, nil, fmt.Errorf("PAN before-PG cancellation lost original retained parent/private peak")
		}
	}
	normalArrays := uint64(0)
	for i, f := range x.Provider.Cost.Arrays {
		if f.Provider != "normal" {
			continue
		}
		n := uint64(x.Provider.Observed.Arrays[i].CommittedUpperBytes)
		if n > math.MaxUint64-normalArrays {
			return 0, nil, ErrUnknown
		}
		normalArrays += n
	}
	whole := uint64(x.Provider.Cost.NormalMainAndArraysUpperBytes)
	if whole < normalArrays || whole-normalArrays > uint64(p.PrivateBaseFloorBytes) {
		return 0, nil, fmt.Errorf("original P0 does not cover fixed normal main")
	}
	return control.Uint64(target), &normalSplitCacheQuotaOriginal{ProtocolVersion: 3, Phase: phase,
		PrivateBaseFloorBytes: p.PrivateBaseFloorBytes, TargetPrivateBytes: control.Uint64(target),
		AllocationPlanSHA256: x.LFCRequest.AllocationPlanSHA256, GuestPagePoolStageSHA256: x.GuestPagePoolStageSHA256}, nil
}

func normalCacheQuotaArrayTarget(v NormalQuotaEnvelope, r arrayRegistryWireRequest, reserve, original control.Uint64) (control.Uint64, error) {
	if v.ProtocolVersion != 3 || v.CacheQuota == nil || reserve == 0 || original == 0 || normalCacheQuotaValidate(v) != nil {
		return 0, ErrUnknown
	}
	x := v.CacheQuota
	s := x.Provider.Observed
	total := uint64(reserve)
	for i, f := range x.Provider.Cost.Arrays {
		span := r.Ranges[i]
		if uint64(f.GranuleBytes) != span.Page || span.Page == 0 || span.Page&(span.Page-1) != 0 {
			return 0, fmt.Errorf("PAN original provider/registry granule changed")
		}
		if f.Provider == "hugetlb" {
			if x.GuestPagePoolStageSHA256 == "" {
				return 0, fmt.Errorf("PAN huge arrays lack independent original Guest stage")
			}
			continue // 整Huge池责任由full Source独立持有，不能放入normal A。
		}
		n := uint64(v.PGRequest.TargetBuffers)
		if span.Element == 0 || n > math.MaxUint64/span.Element || n*span.Element > math.MaxUint64-span.Page+1 {
			return 0, ErrUnknown
		}
		upper := (n*span.Element + span.Page - 1) &^ (span.Page - 1)
		if v.Phase == "cache-reserve-peak" {
			if uint64(s.Arrays[i].CommittedUpperBytes) > upper {
				upper = uint64(s.Arrays[i].CommittedUpperBytes)
			}
		} else {
			upper = uint64(s.Arrays[i].CommittedUpperBytes)
			if v.PGRequest.TargetBuffers < v.PGFence.Observed.HighBuffers {
				actual, e := normalQuotaReleasedArrayUpper(s.Arrays[i], span, n)
				if e != nil {
					return 0, e
				}
				upper = actual
			}
		}
		if upper > span.Mapped || upper > math.MaxUint64-total {
			return 0, ErrUnknown
		}
		total += upper
	}
	if total > math.MaxInt64-(64<<10-1) {
		return 0, ErrUnknown
	}
	total = (total + (64 << 10) - 1) &^ uint64((64<<10)-1)
	if v.Phase == CacheCancelBeforePGRetainParentPhase {
		if total > uint64(original) {
			return 0, fmt.Errorf("PAN before-PG cancellation cannot borrow uncovered array capacity")
		}
		return original, nil
	}
	if v.Phase == "cache-reserve-peak" && total < uint64(original) {
		total = uint64(original)
	}
	return control.Uint64(total), nil
}
