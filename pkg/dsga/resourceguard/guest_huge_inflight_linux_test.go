//go:build linux

package resourceguard

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestGuestHugeInflightChargesWholePoolOnce(t *testing.T) {
	f := normalInflightTestFacts(t)
	ref, err := LookupPhysicalKernelBuild(GuestHugePhysicalKernelProfileID)
	require.NoError(t, err)
	f.Build = ref
	f.Physical.KernelRelease, f.Physical.KernelNotesSHA256 = ref.KernelRelease, ref.KernelNotesSHA256
	f.HugeStatesZero = false
	f.GuestHugeHstates = []guestHugeInflightHstate{{2048, "1 5 2 1 0 0 4 0 0 4 0 0"}, {1048576, "1 0 0 0 0 0 0 0 0 0 0 0"}}
	pools, total, err := f.guestHugePhysicalPools()
	require.NoError(t, err)
	require.EqualValues(t, 10<<20, total)
	require.NoError(t, f.matchOriginalGuestHugeLimits(Limits{HugePools: pools}))
	in := normalInflightPlanningInput{MaximumBytes: 64 << 30, NormalLeavesBytes: 512 << 20, SystemBytes: 128 << 20}
	paid, err := normalInflightPlanCPUFixed(f, in, ref, normalInflightCompiledCPUCeiling)
	require.NoError(t, err)
	pools[0].Pages--
	require.Error(t, f.matchOriginalGuestHugeLimits(Limits{HugePools: pools}))
	f.GuestHugeHstates[0].PoolABI = "1 0 0 0 0 0 4 0 0 4 0 0"
	zero, err := normalInflightPlanCPUFixed(f, in, ref, normalInflightCompiledCPUCeiling)
	require.NoError(t, err)
	require.Equal(t, zero.ConditionalNormalTargetBytes, paid.ConditionalNormalTargetBytes)
	require.Equal(t, zero.OutsideKernelAndInitialRootBytes, paid.OutsideKernelAndInitialRootBytes)
	require.Equal(t, zero.TotalRequiredBytes+total, paid.TotalRequiredBytes)
	for _, broken := range []string{"1 5 2 1 0 0 5 0 1 4 0 0", "1 5 2 1 0 0 4 0 0 4 1 0", "", "1 5 2 3 0 0 4 0 0 4 0 0"} {
		f.GuestHugeHstates[0].PoolABI = broken
		_, _, err = f.guestHugePhysicalPools()
		require.Error(t, err)
	}
	f.GuestHugeHstates = nil
	f.HugeStatesZero = true
	_, _, err = f.guestHugePhysicalPools()
	require.Error(t, err)
}
