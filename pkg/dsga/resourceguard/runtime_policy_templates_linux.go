//go:build linux

package resourceguard

import (
	"encoding/json"
	"fmt"
)

// 只复用原严格策略类型，不复制其ABI/build白名单或放宽既有资格。
// 此处校验静态依赖/额度一致性，不制造需要真实内核与原WAL的Origin对象。
func validateRenderedRuntimePolicyAssets(raw []byte, document RuntimeDocument, source SourceConfig, assets map[string][]byte) error {
	if source.CompactBoot != nil {
		return validateCompactRenderedRuntimePolicyAssets(raw, document, source, assets)
	}
	effective, e := deriveGuestPagePoolEffective(raw, document, source)
	if e != nil {
		return e
	}
	for _, name := range runtimePolicyAssetOrder {
		a, present := assets[name]
		if !present {
			continue
		}
		var refs struct {
			Version uint32 `json:"guest_page_pool_protocol_version"`
			Digest  string `json:"guest_page_pool_policy_sha256"`
		}
		if e = json.Unmarshal(a, &refs); e != nil {
			return e
		}
		if e = guestPagePoolPolicyReference(effective, refs.Version, refs.Digest); e != nil {
			return e
		}
	}
	var physical PhysicalKernelOriginPolicy
	if err := json.Unmarshal(assets["dsga-physical-kernel.json"], &physical); err != nil {
		return err
	}
	if err := physical.Validate(); err != nil {
		return err
	}
	if ref, err := LookupPhysicalKernelBuild(physical.ProfileID); err == nil && ref.HugeMigrationPoolOnly() &&
		(document.ProtocolVersion != 4 || !effective.enabled()) {
		return fmt.Errorf("Guest HugeTLB kernel requires original Runtime4")
	}
	if policy, ok := assets["dsga-kernel-bootstrap.json"]; ok {
		inputs := kernelPrepRawInputs{RuntimeRaw: raw, PhysicalPolicyRaw: assets["dsga-physical-kernel.json"], PolicyRaw: policy}
		if ref, err := LookupPhysicalKernelBuild(physical.ProfileID); err == nil && ref.ControlMetadataGuard() {
			if _, err := decodeNormalKernelPrepV2(inputs, source.Config); err != nil {
				return err
			}
		} else if _, err := inputs.decode(source.Config); err != nil {
			return err
		}
	}
	if policy, ok := assets["dsga-prebootstrap-system.json"]; ok {
		var p prebootstrapSystemPolicy
		if err := json.Unmarshal(policy, &p); err != nil {
			return err
		}
		if err := p.validate(); err != nil {
			return err
		}
		if p.PhysicalProfileID != physical.ProfileID || !source.Config.SystemCgroup || source.Limits.SystemMemoryMaxBytes == 0 {
			return fmt.Errorf("pre-system template differs from original physical/System source")
		}
		for _, pool := range source.Limits.HugePools {
			if !effective.enabled() && pool.Pages != 0 {
				return fmt.Errorf("pre-system template requires original zero HugeTLB pools")
			}
		}
	}
	if policy, ok := assets["dsga-normal-split.json"]; ok {
		var p NormalSplitTopologyPolicy
		if err := json.Unmarshal(policy, &p); err != nil {
			return err
		}
		if err := p.validate(); err != nil {
			return err
		}
		if p.PhysicalProfileID != physical.ProfileID || uint64(p.PrivateMemoryMaxBytes)+uint64(p.InitialArraysMemoryMaxBytes) > uint64(source.Limits.MemoryMaxBytes) || source.Limits.PidsMaxTasks <= p.PrivatePidsMaxTasks {
			return fmt.Errorf("split template exceeds original parent memory/tasks")
		}
	}
	if raw, has := assets["dsga-normal-split.json"]; has {
		var split NormalSplitTopologyPolicy
		if e := json.Unmarshal(raw, &split); e != nil {
			return e
		}
		if e := validateCachePolicy5NativeAssets(split, source, assets); e != nil {
			return e
		}
	}
	if policy, ok := assets["dsga-native-birth.json"]; ok {
		var p nativeBirthPolicy
		if err := json.Unmarshal(policy, &p); err != nil {
			return err
		}
		if err := p.validate(); err != nil {
			return err
		}
		if err := validateGuestPagePoolNativeRuntime(raw, source, p); err != nil {
			return err
		}
		if e := validateNativePrewarmBudget(p, source.Limits); e != nil {
			return e
		}
		// 原ABI/地址空间几何仍由现有reader校验；不在纯模板阶段生成nonce/ProcessIdentity。
		if source.Limits.AddressSpaceMaxBytes == 0 {
			return fmt.Errorf("native template lacks original AS hard limit")
		}
	}
	return nil
}
