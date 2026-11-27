package resourceguard

import (
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
)

const GuestCacheAllocationSourceScope = "neon-dsga-original-normal-cache-source-v3"
const GuestQualificationArtifactScopeV2 = "neon-dsga-original-guest-qualification-artifact-v2"

// 这些值是原PM的四个map_files对象与可信ABI的只读几何；Maximum/Mapped是VA
// 上限，绝不是已分配物理页、RSS或可以返还的预算。普通页首版明确排除Huge族。
type GuestCacheArrayGeometry struct {
	ElementBytes  control.Uint64 `json:"element_bytes"`
	GranuleBytes  control.Uint64 `json:"granule_bytes"`
	MaximumBytes  control.Uint64 `json:"maximum_bytes"`
	MappedBytes   control.Uint64 `json:"mapped_bytes"`
	BackingDevice control.Uint64 `json:"backing_device"`
	BackingInode  control.Uint64 `json:"backing_inode"`
}

// 只由原Root同一flock下的来源工厂填充。此结构不带资格/ready bool，也不
// 允许RPC调用者提供P/A/N。Prewarm reserve已在原P0/System中，不在下面再累加。
type GuestCacheAllocationSource struct {
	ProtocolVersion         uint32                     `json:"protocol_version"`
	Scope                   string                     `json:"scope"`
	NativeBirth             NativeBirthRef             `json:"native_birth"`
	NativePolicySHA256      string                     `json:"native_policy_sha256"`
	NativeBinarySHA256      string                     `json:"native_binary_sha256"`
	SplitPolicySHA256       string                     `json:"split_policy_sha256"`
	SplitIntentSHA256       string                     `json:"split_intent_sha256"`
	SplitCompletionSHA256   string                     `json:"split_completion_sha256"`
	NormalSourceSHA256      string                     `json:"normal_source_sha256"`
	PGmajor                 uint32                     `json:"pg_major"`
	PGBootID                control.Uint64             `json:"pg_boot_id"`
	MappingGeneration       control.Uint64             `json:"mapping_generation"`
	MinimumBuffers          uint32                     `json:"minimum_buffers"`
	MaximumBuffers          uint32                     `json:"maximum_buffers"`
	PrivateBaseFloorBytes   control.Uint64             `json:"private_base_floor_bytes"`
	ArrayHelperReserveBytes control.Uint64             `json:"array_helper_reserve_bytes"`
	PrivateCgroupDevice     control.Uint64             `json:"private_cgroup_device"`
	PrivateCgroupInode      control.Uint64             `json:"private_cgroup_inode"`
	ArraysCgroupDevice      control.Uint64             `json:"arrays_cgroup_device"`
	ArraysCgroupInode       control.Uint64             `json:"arrays_cgroup_inode"`
	PrewarmEnvelope         PrewarmEnvelope            `json:"prewarm_envelope"`
	Arrays                  [4]GuestCacheArrayGeometry `json:"arrays"`
}

func (c GuestCacheAllocationSource) Validate() error {
	abi, e := nativeBirthABIForPG(c.PGmajor)
	if e != nil || c.ProtocolVersion != 3 || c.Scope != GuestCacheAllocationSourceScope ||
		c.NativeBirth.validate() != nil || c.PGBootID == 0 || c.MappingGeneration == 0 ||
		c.MinimumBuffers < 16 || c.MaximumBuffers < c.MinimumBuffers || c.MaximumBuffers > uint32(math.MaxInt32/2) ||
		c.PrivateBaseFloorBytes == 0 || uint64(c.PrivateBaseFloorBytes) >= math.MaxInt64 || uint64(c.PrivateBaseFloorBytes)%(64<<10) != 0 ||
		c.ArrayHelperReserveBytes == 0 || uint64(c.ArrayHelperReserveBytes) >= math.MaxInt64 ||
		c.PrivateCgroupDevice == 0 || c.PrivateCgroupInode == 0 || c.ArraysCgroupDevice == 0 || c.ArraysCgroupInode == 0 ||
		c.PrivateCgroupDevice != c.ArraysCgroupDevice || c.PrivateCgroupInode == c.ArraysCgroupInode || c.PrewarmEnvelope.Validate() != nil ||
		c.PrewarmEnvelope.PGPrivateReserveBytes > c.PrivateBaseFloorBytes {
		return fmt.Errorf("incomplete original normal cache source")
	}
	for _, h := range []string{c.NativePolicySHA256, c.NativeBinarySHA256, c.SplitPolicySHA256, c.SplitIntentSHA256, c.SplitCompletionSHA256, c.NormalSourceSHA256} {
		if !physicalDigestValid(h) {
			return fmt.Errorf("cache source original digest missing")
		}
	}
	for i, a := range c.Arrays {
		n, page := uint64(c.MaximumBuffers), uint64(a.GranuleBytes)
		if uint64(a.ElementBytes) != abi.elementBytes[i] || page != uint64(abi.pageBytes) || page != 4096 ||
			uint64(a.ElementBytes) > math.MaxInt64/n || a.MaximumBytes != control.Uint64(n*uint64(a.ElementBytes)) ||
			uint64(a.MaximumBytes) > math.MaxInt64-page+1 || uint64(a.MappedBytes) != (uint64(a.MaximumBytes)+page-1)&^(page-1) ||
			a.BackingDevice == 0 || a.BackingInode == 0 {
			return fmt.Errorf("cache source array geometry is not original normal ABI")
		}
		for j := 0; j < i; j++ {
			b := c.Arrays[j]
			if a.BackingDevice == b.BackingDevice && a.BackingInode == b.BackingInode {
				return fmt.Errorf("cache source arrays alias")
			}
		}
	}
	return nil
}
func (c *GuestCacheAllocationSource) UnmarshalJSON(raw []byte) error {
	type plain GuestCacheAllocationSource
	var p plain
	if e := control.UnmarshalObject(raw, &p); e != nil {
		return e
	}
	next := GuestCacheAllocationSource(p)
	if e := next.Validate(); e != nil {
		return e
	}
	*c = next
	return nil
}
func (c GuestCacheAllocationSource) matchArtifact(a GuestQualificationArtifact) error {
	if c.Validate() != nil || a.ProtocolVersion != 2 || c.NormalSourceSHA256 != a.OriginalSourceSHA256 ||
		c.PrivateBaseFloorBytes > a.PrivateMemoryMaxBytes || c.PrewarmEnvelope.ComputeOutsideReserveBytes > a.CurrentLimits.SystemMemoryMaxBytes {
		return fmt.Errorf("cache source differs from original full Guest source")
	}
	for _, p := range a.CurrentLimits.HugePools {
		if p.Pages != 0 {
			return fmt.Errorf("normal cache source cannot project Huge pool facts")
		}
	}
	return nil
}

type GuestCacheNormalBudget struct {
	PrivateBaseFloorBytes control.Uint64
	PrivateMemoryMaxBytes control.Uint64
	ArraysMemoryMaxBytes  control.Uint64
	ForceUpperBytes       control.Uint64
	CounterGapBytes       control.Uint64
	NormalMemoryMaxBytes  control.Uint64
	OutsideUpperBytes     control.Uint64
}

// CacheNormalBudget是对同一原工厂算式的可核验报价，不是硬限生效或物理释放。
// P=P0+LFC data；A=四数组normal prefix+原helper；F/counter/Outside逐项只计一次。
// 固定main、静态预热PG reserve已包含P0；System/Outside静态reserve不重复加进A。
func (a GuestQualificationArtifact) CacheNormalBudget(buffers uint32, lfc control.Uint64) (GuestCacheNormalBudget, error) {
	var out GuestCacheNormalBudget
	if a.Validate() != nil || a.ProtocolVersion != 2 || a.CacheSource == nil {
		return out, fmt.Errorf("original cache source unavailable")
	}
	c := a.CacheSource
	if buffers < c.MinimumBuffers || buffers > c.MaximumBuffers || uint64(lfc) > math.MaxInt64 || uint64(lfc)%(1<<20) != 0 ||
		uint64(lfc) > math.MaxInt64-uint64(c.PrivateBaseFloorBytes)-(64<<10-1) {
		return out, fmt.Errorf("cache target exceeds original geometry")
	}
	private := (uint64(c.PrivateBaseFloorBytes) + uint64(lfc) + (64 << 10) - 1) &^ uint64((64<<10)-1)
	arrays := uint64(c.ArrayHelperReserveBytes)
	for _, g := range c.Arrays {
		n, page := uint64(buffers)*uint64(g.ElementBytes), uint64(g.GranuleBytes)
		upper := (n + page - 1) &^ (page - 1)
		if upper > uint64(g.MappedBytes) || upper > math.MaxInt64-arrays {
			return out, fmt.Errorf("cache array budget overflow")
		}
		arrays += upper
	}
	if arrays > math.MaxInt64-(64<<10-1) || private > math.MaxInt64-arrays {
		return out, fmt.Errorf("cache leaves overflow")
	}
	arrays = (arrays + (64 << 10) - 1) &^ uint64((64<<10)-1)
	var f normalInflightSourceFacts
	var t normalInflightSourceTerms
	if control.UnmarshalObject(a.CurrentFacts, &f) != nil || control.UnmarshalObject(a.InflightTerms, &t) != nil {
		return out, fmt.Errorf("original physical facts unavailable")
	}
	plan, e := normalInflightPlanCPUFixed(f, normalInflightPlanningInput{uint64(a.MaximumVMBytes), private + arrays, uint64(a.CurrentLimits.SystemMemoryMaxBytes)}, f.Build, uint64(a.MaximumVCPUs))
	if e != nil {
		return out, e
	}
	outside, e := qualificationOutside(uint64(a.CurrentLimits.SystemMemoryMaxBytes), plan, t)
	if e != nil || outside != a.Outside {
		return out, fmt.Errorf("cache quote changed original Outside source")
	}
	n := plan.ConditionalNormalTargetBytes
	if n > math.MaxInt64-(64<<10-1) {
		return out, fmt.Errorf("cache normal budget overflow")
	}
	n = (n + (64 << 10) - 1) &^ uint64((64<<10)-1)
	return GuestCacheNormalBudget{c.PrivateBaseFloorBytes, control.Uint64(private), control.Uint64(arrays), control.Uint64(plan.ConditionalForceChargeBytes), control.Uint64(t.CounterHierarchyGapBytes), control.Uint64(n), outside.TotalBytes}, nil
}
