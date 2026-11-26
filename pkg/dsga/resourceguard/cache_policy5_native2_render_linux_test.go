//go:build linux

package resourceguard

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"testing"
)

func cachePolicy5RenderedDocument(t *testing.T, enabled bool) RuntimeDocument {
	t.Helper()
	d := metadataWiringDocument(t)
	templates, e := parseRuntimePolicyTemplates(d.PolicyTemplatesJSON)
	require.NoError(t, e)
	for i := range templates.Templates {
		p := map[string]json.RawMessage{}
		require.NoError(t, json.Unmarshal(templates.Templates[i].Policy, &p))
		switch templates.Templates[i].Asset {
		case "dsga-normal-split.json":
			p["protocol_version"] = json.RawMessage("5")
			p["private_base_floor_bytes"] = p["private_memory_max_bytes"]
		case "dsga-native-birth.json":
			p["protocol_version"] = json.RawMessage("2")
			p["scope"], e = json.Marshal(nativeBirthPolicyScopeV2)
			require.NoError(t, e)
			p["cache_allocation_protocol_version"] = json.RawMessage("3")
			envelope := PrewarmEnvelope{ProtocolVersion: 1}
			if enabled {
				envelope = PrewarmEnvelope{ProtocolVersion: 1, Enabled: true, PGPrivateReserveBytes: 1 << 20, ComputeOutsideReserveBytes: 4 << 20, MetadataDecodedMaxBytes: 1 << 20, MetadataEncodedMaxBytes: 1 << 20, DecompressWindowMaxBytes: 1 << 20, WorkersMax: 1, BatchPagesMax: 16, RequestsPerSecondMax: 1, TaskPagesMax: 16, TaskLifetimeMSMax: 1000}
			}
			p["prewarm_envelope"], e = json.Marshal(envelope)
			require.NoError(t, e)
		}
		templates.Templates[i].Policy, e = json.Marshal(p)
		require.NoError(t, e)
	}
	return runtimeTemplatesSetBlob(d, runtimeTemplatesEnvelope(templates.Templates))
}
func TestCachePolicy5Native2RenderedNormalSourceAndLaunch(t *testing.T) {
	for _, enabled := range []bool{false, true} {
		t.Run(map[bool]string{false: "disabled", true: "enabled"}[enabled], func(t *testing.T) {
			raw, assets := metadataWiringAssets(t, cachePolicy5RenderedDocument(t, enabled))
			plan, e := DeriveRuntimeBootRequirements(raw, assets)
			require.NoError(t, e)
			require.EqualValues(t, 2, plan.KernelPreparationProtocolVersion())
			require.EqualValues(t, 2, plan.MemoryOriginProtocolVersion())
			require.Equal(t, normalInitialWALFamilyKernelPrepV2, plan.InitialWALFamily())
			var native nativeBirthPolicy
			require.NoError(t, json.Unmarshal(assets["dsga-native-birth.json"], &native))
			require.EqualValues(t, 2, native.ProtocolVersion)
			require.EqualValues(t, 3, native.CacheAllocationProtocolVersion)
			require.Equal(t, enabled, native.PrewarmEnvelope.Enabled)
			var split NormalSplitTopologyPolicy
			require.NoError(t, json.Unmarshal(assets["dsga-normal-split.json"], &split))
			require.EqualValues(t, 5, split.ProtocolVersion)
			require.Equal(t, split.PrivateMemoryMaxBytes, split.PrivateBaseFloorBytes)
			require.Equal(t, split.RuntimeDocumentSHA256, native.RuntimeDocumentSHA256)
			require.Equal(t, physicalDigest(raw), native.RuntimeDocumentSHA256)
			require.Equal(t, split.ResourceSourceSHA256, native.ResourceSourceSHA256)
			settings, e := NativePolicyLaunchSettingsFromPolicyJSON(assets["dsga-native-birth.json"])
			require.NoError(t, e)
			require.Contains(t, settings.Environment, CacheAllocationControlEnvironment+"=enabled-v1")
			require.NoError(t, settings.PrewarmSource.MatchesEnvelope(native.PrewarmEnvelope))
			require.Equal(t, physicalDigest(assets["dsga-native-birth.json"]), settings.PrewarmSource.NativePolicySHA256)
		})
	}
}
