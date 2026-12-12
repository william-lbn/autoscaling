//go:build linux

package resourceguard

import (
	"encoding/json"
	"fmt"
	"math"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

func compactGuestTemplateReference(raw []byte, version uint32, digest string) error {
	if version != 0 || digest != "" {
		return fmt.Errorf("compact startup has no Guest HugeTLB policy")
	}
	return validateGuestPagePoolReferenceJSON(raw, version, digest)
}

func compactPhysicalTemplate(raw []byte, runtime []byte, source SourceConfig) error {
	type plain PhysicalKernelOriginPolicy
	var policy plain
	if err := control.UnmarshalObject(raw, &policy); err != nil {
		return err
	}
	if err := compactGuestTemplateReference(raw, policy.GuestPagePoolProtocolVersion, policy.GuestPagePoolPolicySHA256); err != nil {
		return err
	}
	ref := CompactKernelForPolicy(source.CompactBoot)
	if source.CompactBoot == nil || source.validateCompactBootPolicy() != nil || policy.ProtocolVersion != 1 ||
		policy.ProfileID != ref.ProfileID || policy.KernelRelease != ref.KernelRelease ||
		policy.KernelArtifactSHA256 != ref.KernelArtifactSHA256 || policy.KernelConfigSHA256 != ref.KernelConfigSHA256 ||
		policy.KernelNotesSHA256 != ref.KernelNotesSHA256 || policy.RuntimeDocumentSHA256 != physicalDigest(runtime) {
		return fmt.Errorf("compact physical template requires the exact frozen build and runtime")
	}
	return nil
}

func compactKernelTemplate(raw, physical, runtime []byte, source SourceConfig) (NormalV2KernelBootstrapPolicy, error) {
	type plain NormalV2KernelBootstrapPolicy
	var p plain
	if err := control.UnmarshalObject(raw, &p); err != nil {
		return NormalV2KernelBootstrapPolicy{}, err
	}
	if err := compactGuestTemplateReference(raw, p.GuestPagePoolProtocolVersion, p.GuestPagePoolPolicySHA256); err != nil {
		return NormalV2KernelBootstrapPolicy{}, err
	}
	if source.CompactBoot == nil || p.ProtocolVersion != 2 || p.ProfileID == "" || p.ProfileID != CompactKernelForPolicy(source.CompactBoot).ProfileID ||
		p.RuntimeDocumentSHA256 != physicalDigest(runtime) || p.PhysicalOriginPolicySHA256 != physicalDigest(physical) ||
		p.MaxUserNamespaces == nil || *p.MaxUserNamespaces != 0 || p.ModulesDisabled != 1 || p.NUMABalancing != 0 ||
		p.DemotionEnabled || p.Controls.PIDMax != source.CompactBoot.PIDHardLimit || p.Controls.Validate() != nil {
		return NormalV2KernelBootstrapPolicy{}, fmt.Errorf("compact allocator policy differs from the original fixed kernel or PID source")
	}
	return NormalV2KernelBootstrapPolicy(p), nil
}

func compactSystemTemplate(raw, runtime []byte, source SourceConfig) error {
	type plain prebootstrapSystemPolicy
	var p plain
	if err := control.UnmarshalObject(raw, &p); err != nil {
		return err
	}
	if err := compactGuestTemplateReference(raw, p.GuestPagePoolProtocolVersion, p.GuestPagePoolPolicySHA256); err != nil {
		return err
	}
	if p.Scope != preSystemScope || p.ProtocolVersion != 3 || p.PhysicalProfileID == "" || p.PhysicalProfileID != CompactKernelForPolicy(source.CompactBoot).ProfileID ||
		p.RuntimeDocumentSHA256 != physicalDigest(runtime) || !physicalDigestValid(p.FilesystemProfileSHA256) ||
		!source.Config.SystemCgroup || p.BootMemoryUpperBytes == 0 || p.BootMemoryUpperBytes != source.Limits.SystemMemoryMaxBytes ||
		uint64(p.BootMemoryUpperBytes)%(64<<10) != 0 {
		return fmt.Errorf("compact System template differs from the original fixed System ceiling")
	}
	return nil
}

func runtimeSplitTopologyPolicy(raw, runtime []byte, document RuntimeDocument, source SourceConfig) (NormalSplitTopologyPolicy, error) {
	if source.CompactBoot == nil {
		var p NormalSplitTopologyPolicy
		err := json.Unmarshal(raw, &p)
		return p, err
	}
	type plain NormalSplitTopologyPolicy
	var p plain
	if err := control.UnmarshalObject(raw, &p); err != nil {
		return NormalSplitTopologyPolicy{}, err
	}
	if err := compactGuestTemplateReference(raw, p.GuestPagePoolProtocolVersion, p.GuestPagePoolPolicySHA256); err != nil {
		return NormalSplitTopologyPolicy{}, err
	}
	if p.ProtocolVersion != 4 || p.MemoryOriginProtocolVersion != 2 || p.Scope != normalSplitScope ||
		p.PhysicalProfileID == "" || p.PhysicalProfileID != CompactKernelForPolicy(source.CompactBoot).ProfileID || p.RuntimeDocumentSHA256 != physicalDigest(runtime) ||
		p.ResourceSourceSHA256 != document.SourceSHA256 || p.PrivateBaseFloorBytes != 0 ||
		p.PrivateMemoryMaxBytes == 0 || p.InitialArraysMemoryMaxBytes == 0 || p.PrivatePidsMaxTasks == 0 ||
		p.PrivatePidsMaxTasks >= source.Limits.PidsMaxTasks || uint64(p.PrivateMemoryMaxBytes)%(64<<10) != 0 ||
		uint64(p.InitialArraysMemoryMaxBytes)%(64<<10) != 0 || uint64(p.InitialArraysMemoryMaxBytes) >= math.MaxInt64 ||
		uint64(p.PrivateMemoryMaxBytes) >= math.MaxInt64-uint64(p.InitialArraysMemoryMaxBytes) ||
		p.PrivateMemoryMaxBytes+p.InitialArraysMemoryMaxBytes > source.Limits.MemoryMaxBytes {
		return NormalSplitTopologyPolicy{}, fmt.Errorf("compact original role split differs from the fixed source ceilings")
	}
	return NormalSplitTopologyPolicy(p), nil
}

func validateCompactRenderedRuntimePolicyAssets(raw []byte, document RuntimeDocument, source SourceConfig, assets map[string][]byte) error {
	if document.ProtocolVersion != 3 || source.CompactBoot == nil {
		return fmt.Errorf("compact policy assets require original Runtime3 and fixed startup")
	}
	physical := assets["dsga-physical-kernel.json"]
	if err := compactPhysicalTemplate(physical, raw, source); err != nil {
		return err
	}
	if _, err := compactKernelTemplate(assets["dsga-kernel-bootstrap.json"], physical, raw, source); err != nil {
		return err
	}
	if err := compactSystemTemplate(assets["dsga-prebootstrap-system.json"], raw, source); err != nil {
		return err
	}
	if _, err := runtimeSplitTopologyPolicy(assets["dsga-normal-split.json"], raw, document, source); err != nil {
		return err
	}
	var native nativeBirthPolicy
	if err := json.Unmarshal(assets["dsga-native-birth.json"], &native); err != nil {
		return err
	}
	if err := native.validate(); err != nil {
		return err
	}
	if !native.ArrayProvider.empty() || native.RuntimeDocumentSHA256 != physicalDigest(raw) || native.ResourceSourceSHA256 != document.SourceSHA256 {
		return fmt.Errorf("compact native policy differs from the original fixed runtime")
	}
	if err := validateGuestPagePoolNativeRuntime(raw, source, native); err != nil {
		return err
	}
	return validateNativePrewarmBudget(native, source.Limits)
}
