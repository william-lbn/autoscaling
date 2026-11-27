package v1

import (
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"math"
	"testing"
)

func hugeHostRuntimeVM() *VirtualMachine {
	vm := strictRuntimeCPUVM()
	vm.Spec.DSGABootstrap.RuntimeContractVersion = RuntimeContractHostHuge
	vm.Spec.DSGABootstrap.HostMemoryBacking = &DSGAHostMemoryBacking{ProtocolVersion: 1, PageSizeBytes: 2 << 20, RunnerNormalMemoryBytes: 512 << 20}
	vm.Spec.Guest.MemorySlotSize = resource.MustParse("1Gi")
	vm.Spec.Guest.MemorySlots.Min, vm.Spec.Guest.MemorySlots.Max, vm.Spec.Guest.MemorySlots.Use = 1, 4, 1
	vm.Spec.PodResources.Requests[core.ResourceMemory] = resource.MustParse("512Mi")
	vm.Spec.PodResources.Limits[core.ResourceMemory] = resource.MustParse("512Mi")
	vm.Spec.PodResources.Requests["hugepages-2Mi"] = resource.MustParse("4Gi")
	vm.Spec.PodResources.Limits["hugepages-2Mi"] = resource.MustParse("4Gi")
	return vm
}

func TestHostBackingKeepsGuestNormalAndIndependentHugeAxes(t *testing.T) {
	vm := hugeHostRuntimeVM()
	held, err := vm.DSGABootstrapHeld()
	require.True(t, held)
	require.NoError(t, err)
	before, err := vm.Spec.DSGARuntimeHostMemoryBudget()
	require.NoError(t, err)
	require.EqualValues(t, 512<<20, before.RunnerNormalMemoryBytes)
	require.EqualValues(t, 4<<30, before.HugeMemoryBytes)
	require.Equal(t, core.ResourceName("hugepages-2Mi"), before.HugeResourceName)
	vm.Spec.Guest.MemorySlots.Use = 4
	after, err := vm.Spec.DSGARuntimeHostMemoryBudget()
	require.NoError(t, err)
	require.Equal(t, before, after, "Guest grow/shrink does not release full Host pool")
	maximum, committed, err := vm.Spec.DSGARuntimeCPUBudget()
	require.NoError(t, err)
	require.EqualValues(t, 2000, maximum)
	require.EqualValues(t, 2000, committed)
	require.True(t, RuntimeHasFixedCPU(1))
	require.True(t, RuntimeHasFixedCPU(2))
	require.False(t, RuntimeHasFixedCPU(3))
	copy := vm.DeepCopy()
	copy.Spec.DSGABootstrap.HostMemoryBacking.RunnerNormalMemoryBytes++
	require.NotEqual(t, vm.Spec.DSGABootstrap.HostMemoryBacking.RunnerNormalMemoryBytes, copy.Spec.DSGABootstrap.HostMemoryBacking.RunnerNormalMemoryBytes)
}

func TestHostBackingRejectsProjectionDoubleChargeAndIncompleteFrozenBudgets(t *testing.T) {
	for _, mode := range []string{"no-backing", "unknown-backing", "nonpower-hstate", "overflow-hstate", "normal-missing", "normal-unequal",
		"normal-includes-huge", "huge-missing", "huge-under-max", "huge-unequal", "extra-hstate", "fractional-normal", "overflow-geometry"} {
		t.Run(mode, func(t *testing.T) {
			vm := hugeHostRuntimeVM()
			switch mode {
			case "no-backing":
				vm.Spec.DSGABootstrap.HostMemoryBacking = nil
			case "unknown-backing":
				vm.Spec.DSGABootstrap.HostMemoryBacking.ProtocolVersion = 2
			case "nonpower-hstate":
				vm.Spec.DSGABootstrap.HostMemoryBacking.PageSizeBytes = 3 << 20
			case "overflow-hstate":
				vm.Spec.DSGABootstrap.HostMemoryBacking.PageSizeBytes = math.MaxUint64
			case "normal-missing":
				delete(vm.Spec.PodResources.Requests, core.ResourceMemory)
			case "normal-unequal":
				vm.Spec.PodResources.Limits[core.ResourceMemory] = resource.MustParse("1Gi")
			case "normal-includes-huge":
				vm.Spec.PodResources.Requests[core.ResourceMemory] = resource.MustParse("4608Mi")
				vm.Spec.PodResources.Limits[core.ResourceMemory] = resource.MustParse("4608Mi")
			case "huge-missing":
				delete(vm.Spec.PodResources.Requests, "hugepages-2Mi")
			case "huge-under-max":
				vm.Spec.PodResources.Requests["hugepages-2Mi"] = resource.MustParse("1Gi")
				vm.Spec.PodResources.Limits["hugepages-2Mi"] = resource.MustParse("1Gi")
			case "huge-unequal":
				vm.Spec.PodResources.Limits["hugepages-2Mi"] = resource.MustParse("8Gi")
			case "extra-hstate":
				vm.Spec.PodResources.Requests["hugepages-1Gi"] = resource.MustParse("1Gi")
			case "fractional-normal":
				vm.Spec.PodResources.Requests[core.ResourceMemory] = resource.MustParse("536870912.1")
			case "overflow-geometry":
				vm.Spec.Guest.MemorySlotSize = *resource.NewQuantity(math.MaxInt64, resource.BinarySI)
			}
			_, err := vm.Spec.DSGARuntimeHostMemoryBudget()
			require.Error(t, err)
			_, _, err = vm.Spec.DSGARuntimeCPUBudget()
			require.Error(t, err, "CPU1 inheritance cannot bypass invalid Host backing")
		})
	}
}

func TestHostBackingImmutableFromHeldCreationAndNoHistoricalUpgrade(t *testing.T) {
	old := hugeHostRuntimeVM()
	for _, mode := range []string{"remove", "normal", "page", "version"} {
		t.Run(mode, func(t *testing.T) {
			next := old.DeepCopy()
			switch mode {
			case "remove":
				next.Spec.DSGABootstrap.HostMemoryBacking = nil
			case "normal":
				next.Spec.DSGABootstrap.HostMemoryBacking.RunnerNormalMemoryBytes++
			case "page":
				next.Spec.DSGABootstrap.HostMemoryBacking.PageSizeBytes = 1 << 30
			case "version":
				next.Spec.DSGABootstrap.RuntimeContractVersion = 1
			}
			require.Error(t, next.validateDSGABootstrapUpdate(old))
		})
	}
	for _, version := range []uint32{0, 1} {
		vm := hugeHostRuntimeVM()
		vm.Spec.DSGABootstrap.RuntimeContractVersion = version
		_, err := vm.DSGABootstrapHeld()
		require.Error(t, err)
	}
	require.NoError(t, strictRuntimeCPUVM().Spec.validateDSGARuntimeContract(), "Runtime1 projection remains frozen")
	page, err := HostHugeResourceName(4 << 20)
	require.NoError(t, err)
	require.Equal(t, core.ResourceName("hugepages-4Mi"), page, "structural API is parameterized; native hstate qualification is separate")
}
