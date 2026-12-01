//go:build linux

package resourceguard

import (
	"github.com/stretchr/testify/require"
	"testing"
)

// Exercise the same measured-kernel lookup used by early boot and the pinned
// handoff. Mix real values from two reviewed builds to catch partial matching.
func TestGuestHugeOriginalKernelAndRegion(t *testing.T) {
	b3, err := LookupPhysicalKernelBuild(GuestHugePhysicalKernelProfileID)
	require.NoError(t, err)
	old, err := LookupPhysicalKernelBuild(NormalSplitMetadataV1PhysicalKernelProfileID)
	require.NoError(t, err)
	for _, ref := range []PhysicalKernelBuildReference{b3, old} {
		snapshot := kernelPrepSnapshot{KernelRelease: ref.KernelRelease, KernelNotesSHA256: ref.KernelNotesSHA256, CommandLine: NormalV2KernelBootstrapArg}
		got, err := measuredKernelPrepV2Build(snapshot)
		require.NoError(t, err)
		require.Equal(t, ref, got)
		snapshot.CommandLine += " " + NormalV2KernelBootstrapArg
		_, err = measuredKernelPrepV2Build(snapshot)
		require.Error(t, err)
		require.True(t, normalOrdinaryStockUdevKmodCompressionMayBeAbsent(ref))
		region := guestMaximumFixture(t)
		region.ProtocolVersion, region.Scope, region.Build = 2, guestMemoryMaximumMetadataScope, ref
		require.NoError(t, region.validate())
		region.ProtocolVersion, region.Scope = 1, guestMemoryMaximumScope
		require.Error(t, region.validate())
		h := metadataWiringHandoffFixture(t)
		h.Build = ref
		require.NoError(t, h.validate())
		h.Build.KernelNotesSHA256 = h.PreparationSHA256
		require.Error(t, h.validate())
	}
	_, err = measuredKernelPrepV2Build(kernelPrepSnapshot{KernelRelease: b3.KernelRelease, KernelNotesSHA256: old.KernelNotesSHA256, CommandLine: NormalV2KernelBootstrapArg})
	require.Error(t, err)
	b3.KernelConfigSHA256 = old.KernelConfigSHA256
	require.False(t, normalOrdinaryStockUdevKmodCompressionMayBeAbsent(b3))
}
