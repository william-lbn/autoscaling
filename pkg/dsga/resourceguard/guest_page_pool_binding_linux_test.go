//go:build linux

package resourceguard

import (
	"bytes"
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

// U模型仅验证同原完整raw/阶段合同；不替代实际Guest模式/Root出生验收。
func guestPagePoolRuntimeFixture(t *testing.T) RuntimeDocument {
	t.Helper()
	d := metadataWiringDocument(t)
	var s SourceConfig
	require.NoError(t, json.Unmarshal(d.SourceJSON, &s))
	s.Config.ExecutionModel = TrustedControllerExecutionModel
	s.Limits.HugePools[0].Pages = 16
	d.SourceJSON, _ = json.Marshal(s)
	d.SourceSHA256 = runtimePolicyDigest(d.SourceJSON)
	ts, e := parseRuntimePolicyTemplates(d.PolicyTemplatesJSON)
	require.NoError(t, e)
	ts.ProtocolVersion = 2
	ts.Scope = runtimeTemplatesScopeV2
	ts.GuestPagePool = &GuestPagePoolStagePolicy{1, GuestPagePoolStageScope, "hugetlb", "zero", "original-source-limits", "root-bootstrap-before-pg", true}
	for i := range ts.Templates {
		if ts.Templates[i].Asset != "dsga-native-birth.json" {
			continue
		}
		var m map[string]any
		require.NoError(t, json.Unmarshal(ts.Templates[i].Policy, &m))
		m["array_helper_protocol_version"] = 2
		m["array_helper_path"] = fixedArrayHelperPath
		m["array_helper_elf_sha256"] = strings.Repeat("ab", 32)
		m["array_helper_address_space_max_bytes"] = "4194304"
		m["array_helper_memlock_upper_bytes"] = "131072"
		m["array_helper_reserve_bytes"] = "262144"
		m["protocol_version"] = 2
		m["scope"] = nativeBirthPolicyScopeV2
		m["array_provider"] = NativeArrayProviderPolicy{ProtocolVersion: 1, Kind: "hugetlb", PageBytes: [4]uint32{2 << 20, 2 << 20, 2 << 20, 2 << 20}, MainSharedProvider: "normal", HugetlbShmGroupGID: 70}
		ts.Templates[i].Policy, _ = json.Marshal(m)
	}
	d.PolicyTemplatesJSON, _ = json.Marshal(ts)
	d.PolicyTemplatesSHA256 = runtimePolicyDigest(d.PolicyTemplatesJSON)
	d.ProtocolVersion = 4
	d.ComputeStartup = &RuntimeComputeStartup{ProtocolVersion: 1, WorkloadName: "page-pool-compute", NativeConfigSHA256: strings.Repeat("ab", 32), ControlKeyID: "original-key"}
	return d
}
func TestGuestPagePoolRuntime4FullSourceFiveAssetsAndOldKernelIdentity(t *testing.T) {
	d := guestPagePoolRuntimeFixture(t)
	raw, e := json.Marshal(d)
	require.NoError(t, e)
	a, e := RenderRuntimePolicyAssets(raw)
	require.NoError(t, e)
	require.Len(t, a, 6)
	a[RuntimeResourceAssetName] = raw
	plan, e := DeriveRuntimeBootRequirements(raw, a)
	require.NoError(t, e)
	require.True(t, plan.guestPagePool.enabled())
	require.EqualValues(t, 2, plan.KernelPreparationProtocolVersion())
	require.EqualValues(t, 2, plan.MemoryOriginProtocolVersion())
	require.Equal(t, normalInitialWALFamilyKernelPrepV2, plan.InitialWALFamily())
	require.Equal(t, NormalSplitMetadataV1PhysicalKernelProfileID, plan.ProfileID())
	require.Len(t, plan.RequiredKernelArgs(), 8)
	s, e := d.Source()
	require.NoError(t, e)
	require.EqualValues(t, 16, s.Limits.HugePools[0].Pages)
	require.NoError(t, normalImmutableBoundsTarget(plan, s, s.Limits))
	want, _ := plan.guestPagePool.sha()
	for _, name := range runtimePolicyAssetOrder {
		var fields map[string]any
		require.NoError(t, json.Unmarshal(a[name], &fields))
		require.Equal(t, float64(1), fields["guest_page_pool_protocol_version"])
		require.Equal(t, want, fields["guest_page_pool_policy_sha256"])
	}
	again, _ := json.Marshal(d)
	require.True(t, bytes.Equal(raw, again))
	require.False(t, bytes.Contains(d.PolicyTemplatesJSON, []byte("guest_page_pool_policy_sha256")))
	require.False(t, bytes.Contains(d.SourceJSON, []byte("guest_page_pool")))
	n, e := RuntimeProtocolForPolicyTemplates(d.PolicyTemplatesJSON, true)
	require.NoError(t, e)
	require.EqualValues(t, 4, n)
	_, e = RuntimeProtocolForPolicyTemplates(d.PolicyTemplatesJSON, false)
	require.Error(t, e)
	require.NoError(t, ValidateGuestPagePoolBootstrapBuffers(d.PolicyTemplatesJSON, s.Limits, 32*8192))
	require.Error(t, ValidateGuestPagePoolBootstrapBuffers(d.PolicyTemplatesJSON, s.Limits, 32*4096))
	smaller := s.Limits
	smaller.HugePools = append([]HugePool(nil), smaller.HugePools...)
	smaller.HugePools[0].Pages--
	require.NoError(t, normalImmutableBoundsTarget(plan, s, smaller))
	smaller.HugePools[0].Pages = 17
	require.Error(t, normalImmutableBoundsTarget(plan, s, smaller))
	legacy := plan
	legacy.guestPagePool = guestPagePoolEffectivePolicy{}
	require.ErrorContains(t, normalImmutableBoundsTarget(legacy, s, s.Limits), "original HugeTLB target is not zero")
}
func TestGuestPagePoolRuntime4RejectsSourceOrPolicyCrossBindings(t *testing.T) {
	for _, name := range []string{"downgrade", "no-compute", "zero-pool", "wrong-provider", "native1", "missing-asset", "preclaimed-reference"} {
		t.Run(name, func(t *testing.T) {
			d := guestPagePoolRuntimeFixture(t)
			ts, e := parseRuntimePolicyTemplates(d.PolicyTemplatesJSON)
			require.NoError(t, e)
			switch name {
			case "downgrade":
				d.ProtocolVersion = 3
			case "no-compute":
				d.ComputeStartup = nil
			case "zero-pool":
				var s SourceConfig
				require.NoError(t, json.Unmarshal(d.SourceJSON, &s))
				s.Limits.HugePools[0].Pages = 0
				d.SourceJSON, _ = json.Marshal(s)
				d.SourceSHA256 = runtimePolicyDigest(d.SourceJSON)
			case "missing-asset":
				ts.Templates = ts.Templates[:4]
			default:
				for i := range ts.Templates {
					if ts.Templates[i].Asset != "dsga-native-birth.json" {
						continue
					}
					var m map[string]any
					require.NoError(t, json.Unmarshal(ts.Templates[i].Policy, &m))
					switch name {
					case "wrong-provider":
						delete(m, "array_provider")
					case "native1":
						m["protocol_version"] = 1
						m["scope"] = nativeBirthPolicyScope
					case "preclaimed-reference":
						m["guest_page_pool_protocol_version"] = 1
						m["guest_page_pool_policy_sha256"] = strings.Repeat("cd", 32)
					}
					ts.Templates[i].Policy, _ = json.Marshal(m)
				}
			}
			d.PolicyTemplatesJSON, _ = json.Marshal(ts)
			d.PolicyTemplatesSHA256 = runtimePolicyDigest(d.PolicyTemplatesJSON)
			raw, _ := json.Marshal(d)
			_, e = RenderRuntimePolicyAssets(raw)
			require.Error(t, e)
		})
	}
}
func TestGuestPagePoolAccountingRequiresActualUnambiguousMountMode(t *testing.T) {
	good := "1 0 0:1 / / rw - rootfs rootfs rw\n2 1 0:2 / /sys/fs/cgroup rw,nosuid,nodev,noexec - cgroup2 cgroup2 rw\n"
	require.NoError(t, guestPagePoolAccountingMount(good))
	for _, raw := range []string{"", strings.Replace(good, "cgroup2 cgroup2 rw", "cgroup2 cgroup2 rw,memory_hugetlb_accounting", 1), strings.Replace(good, " / /sys/fs/cgroup ", " /delegated /sys/fs/cgroup ", 1), good + "3 1 0:3 / /else rw - cgroup2 cgroup2 rw\n", good + "malformed\n"} {
		require.Error(t, guestPagePoolAccountingMount(raw))
	}
}
func TestGuestPagePoolEarlyActualZeroAndCgroupObservedIsNotNewTarget(t *testing.T) {
	id := Identity{VMUID: "guest-vm", ComputeInstanceID: "guest-compute", GuestBootID: "11111111-2222-3333-4444-555555555555", CgroupDevice: 1, CgroupInode: 2}
	upper := []HugePool{{PageSizeKB: 2048, Pages: 16}, {PageSizeKB: 1048576}}
	o := guestPagePoolObservation{1, "original-guest-page-pool-facts-v1", id, true, []guestPagePoolHstateObservation{{PageSizeKB: 2048}, {PageSizeKB: 1048576}}}
	require.NoError(t, o.validate(id, upper, true))
	o.Pools[0].Pages = 16
	o.Pools[0].FreePages = 16
	require.Error(t, o.validate(id, upper, true))
	require.NoError(t, o.validate(id, upper, false))
	o.Pools[0].ReservedPages = 17
	require.Error(t, o.validate(id, upper, false))
	a := HugeArrayPoolsEvidence{ProtocolVersion: 1, PolicySHA256: strings.Repeat("ab", 32), CgroupDevice: id.CgroupDevice, CgroupInode: id.CgroupInode, PostgresGID: 70, Pools: []HugeArrayHstateEvidence{{PageSizeKB: 2048, MaxBytes: 16 << 20, ReservedMaxBytes: 16 << 20, PoolPages: 8, FreePages: 8}}}
	require.NoError(t, a.validateObserved(id))
	limits := Limits{MemoryMaxBytes: 64 << 20, OutsideUpperBytes: 64 << 20, HugePools: []HugePool{{PageSizeKB: 2048, Pages: 16}}}
	require.Error(t, a.validateFor(id, limits))
	a.Pools[0].CurrentBytes = control.Uint64(18 << 20)
	require.Error(t, a.validateObserved(id))
}
