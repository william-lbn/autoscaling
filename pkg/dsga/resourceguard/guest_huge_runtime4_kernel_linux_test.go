//go:build linux

package resourceguard

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGuestHugeRuntime4UsesExactKernelAndOriginalPoolStage(t *testing.T) {
	document := guestPagePoolRuntimeFixture(t)
	build, err := LookupPhysicalKernelBuild(GuestHugePhysicalKernelProfileID)
	require.NoError(t, err)
	templates, err := parseRuntimePolicyTemplates(document.PolicyTemplatesJSON)
	require.NoError(t, err)
	for i := range templates.Templates {
		entry := &templates.Templates[i]
		var policy map[string]any
		require.NoError(t, json.Unmarshal(entry.Policy, &policy))
		switch entry.Asset {
		case "dsga-physical-kernel.json":
			policy["profile_id"], policy["kernel_release"] = build.ProfileID, build.KernelRelease
			policy["kernel_artifact_sha256"] = build.KernelArtifactSHA256
			policy["kernel_config_sha256"] = build.KernelConfigSHA256
			policy["kernel_notes_sha256"] = build.KernelNotesSHA256
		case "dsga-kernel-bootstrap.json":
			policy["profile_id"] = build.ProfileID
		case "dsga-prebootstrap-system.json", "dsga-normal-split.json":
			policy["physical_profile_id"] = build.ProfileID
		}
		entry.Policy, err = json.Marshal(policy)
		require.NoError(t, err)
	}
	document.PolicyTemplatesJSON, err = json.Marshal(templates)
	require.NoError(t, err)
	document.PolicyTemplatesSHA256 = runtimePolicyDigest(document.PolicyTemplatesJSON)
	raw, err := json.Marshal(document)
	require.NoError(t, err)
	assets, err := RenderRuntimePolicyAssets(raw)
	require.NoError(t, err)
	assets[RuntimeResourceAssetName] = raw
	plan, err := DeriveRuntimeBootRequirements(raw, assets)
	require.NoError(t, err)
	require.Equal(t, build, plan.KernelBuildReference())
	require.True(t, plan.guestPagePool.enabled())
	require.True(t, plan.SupportsOrdinaryHostMemoryOrigin())
	require.NoError(t, ValidateGuestHugeCreationTemplates(document.PolicyTemplatesJSON))
	damaged := plan
	damaged.build.KernelNotesSHA256 = damaged.build.KernelConfigSHA256
	require.False(t, damaged.SupportsOrdinaryHostMemoryOrigin())
	damaged = plan
	damaged.guestPagePool = guestPagePoolEffectivePolicy{}
	require.False(t, damaged.SupportsOrdinaryHostMemoryOrigin())
	damaged = plan
	damaged.initialWALFamily = "other"
	require.False(t, damaged.SupportsOrdinaryHostMemoryOrigin())
	source, err := document.Source()
	require.NoError(t, err)
	require.NoError(t, normalImmutableBoundsTarget(plan, source, source.Limits))
	plan.guestPagePool = guestPagePoolEffectivePolicy{}
	require.Error(t, normalImmutableBoundsTarget(plan, source, source.Limits))
}
