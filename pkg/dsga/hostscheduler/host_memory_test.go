package hostscheduler

import (
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"testing"
)

func TestHostMemoryRuntime2DerivesIndependentFullPodVector(t *testing.T) {
	mode := vmv1.CpuScalingModeSysfs
	spec := vmv1.VirtualMachineSpec{CpuScalingMode: &mode, Guest: vmv1.Guest{CPUs: vmv1.CPUs{Min: 500, Use: 500, Max: 2000}, MemorySlotSize: resource.MustParse("1Gi"), MemorySlots: vmv1.MemorySlots{Min: 1, Use: 1, Max: 8}}, DSGABootstrap: &vmv1.DSGABootstrap{RuntimeContractVersion: vmv1.RuntimeContractHostHuge, HostMemoryBacking: &vmv1.DSGAHostMemoryBacking{ProtocolVersion: 1, PageSizeBytes: 2 << 20, RunnerNormalMemoryBytes: 512 << 20}}, PodResources: core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("2"), core.ResourceMemory: resource.MustParse("512Mi"), "hugepages-2Mi": resource.MustParse("8Gi")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("2"), core.ResourceMemory: resource.MustParse("512Mi"), "hugepages-2Mi": resource.MustParse("8Gi")}}}
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{UID: "vm-original"}, Spec: spec}
	pod := &core.Pod{Spec: core.PodSpec{Containers: []core.Container{{Name: "neonvm-runner", Resources: core.ResourceRequirements{Requests: spec.PodResources.Requests.DeepCopy(), Limits: spec.PodResources.Limits.DeepCopy()}}}}}
	n := NodeConfig{Profile: hostguard.Profile{CPUAccountingVersion: 1, HostMemoryAccountingVersion: 1}}
	row := hostguard.Placement{Managed: true, VMUID: string(vm.UID), MemoryBytes: 1 << 30, HostOverheadBytes: 64 << 20, PodMemoryLimitBytes: 512 << 20}
	require.NoError(t, deriveHostMemoryAllocation(n, pod, vm, &row))
	require.EqualValues(t, 1<<30, row.MemoryBytes)
	require.EqualValues(t, 8<<30, row.HostMemory.MaximumVMBytes)
	require.EqualValues(t, 512<<20, row.HostMemory.FixedNormalBytes)
	pod.Spec.Containers[0].Resources.Limits["hugepages-2Mi"] = resource.MustParse("4Gi")
	require.Error(t, deriveHostMemoryAllocation(n, pod, vm, &row))
}
func TestHostMemoryOrdinaryFullPodIncludesInitHugeAndOverhead(t *testing.T) {
	pod := &core.Pod{Spec: core.PodSpec{Containers: []core.Container{{Name: "work", Resources: core.ResourceRequirements{Requests: core.ResourceList{"hugepages-2Mi": resource.MustParse("2Gi")}, Limits: core.ResourceList{"hugepages-2Mi": resource.MustParse("2Gi")}}}}, InitContainers: []core.Container{{Name: "init", Resources: core.ResourceRequirements{Requests: core.ResourceList{"hugepages-2Mi": resource.MustParse("4Gi")}, Limits: core.ResourceList{"hugepages-2Mi": resource.MustParse("4Gi")}}}}, Overhead: core.ResourceList{"hugepages-2Mi": resource.MustParse("2Mi")}}}
	row := hostguard.Placement{MemoryBytes: 1 << 30}
	n := NodeConfig{Profile: hostguard.Profile{HostMemoryAccountingVersion: 1}}
	require.NoError(t, deriveHostMemoryAllocation(n, pod, nil, &row))
	require.Equal(t, hostguard.HostMemoryNormal, row.HostMemory.Kind)
	require.EqualValues(t, (4<<30)+(2<<20), row.HostMemory.HugePools[0].Bytes)
}

func TestHostMemoryUpgradeRetainsPeakButRejectsUncoveredFreshGuest(t *testing.T) {
	old := hostguard.Placement{Namespace: "ns", PodName: "runner", PodUID: "pod-original", VMName: "vm", VMUID: "vm-original", MemoryBytes: 4 << 30, CommittedCPUMillicores: 2000}
	for _, mode := range []string{"same", "smaller", "bigger", "changed-cpu", "changed-uid"} {
		t.Run(mode, func(t *testing.T) {
			derived := old
			derived.HostMemory = &hostguard.HostMemoryAllocation{ProtocolVersion: 1, Kind: hostguard.HostMemoryNormal, HugePools: []hostguard.HugePoolBytes{}}
			switch mode {
			case "smaller":
				derived.MemoryBytes = control.Uint64(2 << 30)
			case "bigger":
				derived.MemoryBytes = 8 << 30
			case "changed-cpu":
				derived.CommittedCPUMillicores = 1000
			case "changed-uid":
				derived.PodUID = "replacement"
			}
			result, err := memoryUpgradePlacement(old, derived)
			if mode == "same" || mode == "smaller" {
				require.NoError(t, err)
				require.Equal(t, old.MemoryBytes, result.MemoryBytes)
				require.Equal(t, old.CommittedCPUMillicores, result.CommittedCPUMillicores)
			} else {
				require.Error(t, err)
				require.Empty(t, result)
			}
		})
	}
}
