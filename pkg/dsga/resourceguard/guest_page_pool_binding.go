package resourceguard

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"reflect"
)

// 这只是原Root对整Guest物理池的实际读回。不能用desired或PG文件预约填充，
// 不能当normal、VM/Host退账凭据；最终完整Source预算在两个阶段始终不变。
type guestPagePoolHstateObservation struct {
	PageSizeKB      control.Uint64 `json:"page_size_kb"`
	Pages           control.Uint64 `json:"pages"`
	FreePages       control.Uint64 `json:"free_pages"`
	ReservedPages   control.Uint64 `json:"reserved_pages"`
	SurplusPages    control.Uint64 `json:"surplus_pages"`
	OvercommitPages control.Uint64 `json:"overcommit_pages"`
}
type guestPagePoolObservation struct {
	ProtocolVersion             uint32                           `json:"protocol_version"`
	Scope                       string                           `json:"scope"`
	Identity                    Identity                         `json:"identity"`
	NormalMemoryExcludesHugeTLB bool                             `json:"normal_memory_excludes_hugetlb"`
	Pools                       []guestPagePoolHstateObservation `json:"pools"`
}

func (o guestPagePoolObservation) validate(id Identity, upper []HugePool, zero bool) error {
	if o.ProtocolVersion != 1 || o.Scope != "original-guest-page-pool-facts-v1" || id.Validate() != nil || o.Identity != id || !o.NormalMemoryExcludesHugeTLB || len(o.Pools) == 0 || len(o.Pools) != len(upper) {
		return fmt.Errorf("original Guest page-pool observation incomplete")
	}
	for i, p := range o.Pools {
		u := upper[i]
		if p.PageSizeKB == 0 || p.PageSizeKB != u.PageSizeKB || i > 0 && p.PageSizeKB <= o.Pools[i-1].PageSizeKB || p.Pages > u.Pages || p.SurplusPages != 0 || p.OvercommitPages != 0 || p.FreePages > p.Pages || p.ReservedPages > p.FreePages || zero && (p.Pages != 0 || p.FreePages != 0 || p.ReservedPages != 0) {
			return fmt.Errorf("original Guest page-pool phase/whole-pool facts differ")
		}
	}
	return nil
}
func (o *guestPagePoolObservation) UnmarshalJSON(raw []byte) error {
	type plain guestPagePoolObservation
	var v plain
	if e := control.UnmarshalObject(raw, &v); e != nil {
		return e
	}
	*o = guestPagePoolObservation(v)
	return nil
}
func (o *guestPagePoolHstateObservation) UnmarshalJSON(raw []byte) error {
	type plain guestPagePoolHstateObservation
	var v plain
	if e := control.UnmarshalObject(raw, &v); e != nil {
		return e
	}
	*o = guestPagePoolHstateObservation(v)
	return nil
}

// 不增加另一预算权威。新页池轴只给原全量Source内的hstate上限，不能改变原任务/
// System/AS。normal、Guest WholePool、Host backing保持独立；旧normal零池原门仍在。
func (s SourceConfig) validateHugePoolCeiling() error {
	switch s.ProtocolVersion {
	case 1:
		if s.HugePoolCeiling != nil {
			return fmt.Errorf("historical resource source cannot declare a second hstate vector")
		}
		return nil
	case 2:
		if s.Config.ExecutionModel != TrustedControllerExecutionModel || s.CompactBoot != nil ||
			len(s.HugePoolCeiling) != len(s.Limits.HugePools) {
			return fmt.Errorf("separate hstate ceilings require a complete trusted Guest pool source")
		}
	default:
		return fmt.Errorf("unsupported resource source protocol %d", s.ProtocolVersion)
	}
	envelope := s.Limits
	envelope.HugePools = s.HugePoolCeiling
	if err := envelope.Validate(); err != nil {
		return err
	}
	var positive bool
	for i, boot := range s.Limits.HugePools {
		maximum := s.HugePoolCeiling[i]
		if boot.PageSizeKB != maximum.PageSizeKB || boot.Pages > maximum.Pages {
			return fmt.Errorf("boot hstate exceeds the frozen ceiling or changes its page size")
		}
		positive = positive || boot.Pages != 0
	}
	if !positive {
		return fmt.Errorf("Guest HugeTLB birth requires a positive startup pool")
	}
	return nil
}

func guestPagePoolImmutableTarget(plan RuntimeBootRequirements, source SourceConfig, target Limits) error {
	if !plan.guestPagePool.enabled() || plan.version != 2 || plan.profile != plan.build.ProfileID || plan.memoryOriginProtocol != 2 || plan.kernelPreparationProtocol != 2 || plan.initialWALFamily != "initial8-kernel-prep-userns-v2" || !plan.build.ControlMetadataGuard() || source.Validate() != nil || plan.sourceSHA != plan.guestPagePool.ResourceSourceSHA256 || plan.runtimeSHA != plan.guestPagePool.RuntimeDocumentSHA256 {
		return fmt.Errorf("original Guest page-pool runtime plan incomplete")
	}
	if _, e := plan.guestPagePool.sha(); e != nil {
		return e
	}
	upper := source.Limits.HugePools
	if source.ProtocolVersion == 2 {
		upper = source.HugePoolCeiling
	}
	if target.Validate() != nil || len(target.HugePools) != len(upper) {
		return fmt.Errorf("Guest page-pool omits original full hstates")
	}
	positive := false
	for i, u := range upper {
		p := target.HugePools[i]
		if u.Pages != 0 {
			positive = true
		}
		if p.PageSizeKB != u.PageSizeKB || p.Pages > u.Pages {
			return fmt.Errorf("Guest page-pool exceeds original full Source ceiling")
		}
	}
	if !positive || target.PidsMaxTasks != source.Limits.PidsMaxTasks || target.SystemMemoryMaxBytes != source.Limits.SystemMemoryMaxBytes || target.AddressSpaceMaxBytes != source.Limits.AddressSpaceMaxBytes {
		return fmt.Errorf("Guest page-pool original immutable dimensions differ")
	}
	return nil
}
func guestPagePoolPolicyReference(p guestPagePoolEffectivePolicy, version uint32, digest string) error {
	if !p.enabled() {
		if version != 0 || digest != "" {
			return fmt.Errorf("Guest page-pool reference on historical runtime")
		}
		return nil
	}
	want, e := p.sha()
	if e != nil || version != 1 || digest != want {
		return fmt.Errorf("Guest page-pool reference differs from complete original Runtime/Source")
	}
	return nil
}
func validateGuestPagePoolNativeRuntime(raw []byte, source SourceConfig, policy nativeBirthPolicy) error {
	var d RuntimeDocument
	if e := json.Unmarshal(raw, &d); e != nil {
		return e
	}
	if d.ProtocolVersion != 4 {
		return guestPagePoolPolicyReference(guestPagePoolEffectivePolicy{}, policy.GuestPagePoolProtocolVersion, policy.GuestPagePoolPolicySHA256)
	}
	effective, e := deriveGuestPagePoolEffective(raw, d, source)
	if e != nil {
		return e
	}
	if e = guestPagePoolPolicyReference(effective, policy.GuestPagePoolProtocolVersion, policy.GuestPagePoolPolicySHA256); e != nil {
		return e
	}
	if effective.enabled() {
		if policy.ArrayProvider.empty() || policy.ProtocolVersion != 2 {
			return fmt.Errorf("Guest page-pool stage requires original HugeTLB NativeBirth2")
		}
		return policy.ArrayProvider.validateBudget(policy.StartupBuffers, policy.ElementBytes, source.Limits)
	}
	return nil
}

// 创建侧只核同原NativeBirth模板的四数组初值覆盖；bootstrap_buffer_bytes是buffer
// 数据域，不能再与normal MemoryMax比较。完整Guest上界仍须由调用方另核一次。
func ValidateGuestPagePoolBootstrapBuffers(templatesRaw []byte, limits Limits, bufferBytes uint64) error {
	return validateGuestPagePoolBuffers(templatesRaw, limits, bufferBytes, true)
}

// ValidateGuestPagePoolTargetBuffers checks the separately rounded physical
// extents of all four native arrays against the selected target's whole pool.
func ValidateGuestPagePoolTargetBuffers(templatesRaw []byte, limits Limits, bufferBytes uint64) error {
	return validateGuestPagePoolBuffers(templatesRaw, limits, bufferBytes, false)
}

func validateGuestPagePoolBuffers(templatesRaw []byte, limits Limits, bufferBytes uint64, birth bool) error {
	t, e := parseRuntimePolicyTemplates(templatesRaw)
	if e != nil || t.ProtocolVersion != 2 || t.GuestPagePool == nil || t.GuestPagePool.Validate() != nil || bufferBytes == 0 {
		return fmt.Errorf("original Guest page-pool bootstrap template incomplete")
	}
	for _, a := range t.Templates {
		if a.Asset != "dsga-native-birth.json" {
			continue
		}
		type plain nativeBirthPolicy
		var v plain
		if e := json.Unmarshal(a.Policy, &v); e != nil {
			return e
		}
		p := nativeBirthPolicy(v)
		if p.ProtocolVersion != 2 || p.ArrayProvider.empty() || p.ElementBytes[1] == 0 || p.StartupBuffers == 0 || p.StartupBuffers > p.MaxBuffers || bufferBytes%p.ElementBytes[1] != 0 {
			return fmt.Errorf("native bootstrap buffers differ from original four-array geometry")
		}
		count := bufferBytes / p.ElementBytes[1]
		if count < uint64(p.StartupBuffers) || count > uint64(p.MaxBuffers) || birth && count != uint64(p.StartupBuffers) {
			return fmt.Errorf("native target buffers outside original physical geometry")
		}
		return p.ArrayProvider.validateBudget(uint32(count), p.ElementBytes, limits)
	}
	return fmt.Errorf("original NativeBirth2 template absent")
}
func guestPagePoolEqualHstates(a, b []HugePool) bool { return reflect.DeepEqual(a, b) }
