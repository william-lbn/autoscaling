package journal

import (
	"encoding/json"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/util/patch"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/types"
	"reflect"
	"testing"
)

func cpuPatchInput(t *testing.T) (*vmv1.VirtualMachine, control.Instance, runnercpu.Observation) {
	t.Helper()
	state, _, _, source := migrationFixture(t)
	vm := &vmv1.VirtualMachine{}
	vm.UID, vm.ResourceVersion, vm.Generation = types.UID(state.VMUID), "source-version", source.CPU.Generation
	vm.Status.Phase, vm.Status.Node, vm.Status.PodName, vm.Status.PodIP = vmv1.VmRunning, source.Node.Name, source.RunnerPod.Name, "192.0.2.1"
	vm.Annotations = map[string]string{control.JournalAnnotation: "presence-only"}
	vm.Spec.DSGABootstrap = &vmv1.DSGABootstrap{VMUID: state.VMUID, Incarnation: state.Incarnation, Ready: true,
		RuntimeContractVersion: vmv1.RuntimeContractFixedCPU, ComputeInstanceID: state.PGInstance.ComputeInstanceID}
	mode := vmv1.CpuScalingModeSysfs
	vm.Spec.CpuScalingMode = &mode
	vm.Spec.Guest.CPUs = vmv1.CPUs{Min: 250, Use: 500, Max: 2000}
	vm.Spec.PodResources = core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("2"), core.ResourceMemory: resource.MustParse("9Gi")}}
	return vm, *state.PGInstance, source.CPU
}

func TestCPUOwnerWritesOnlyGuardedUse(t *testing.T) {
	vm, id, o := cpuPatchInput(t)
	before := vm.DeepCopy()
	for _, target := range []uint32{250, 625, 1000, 2000} {
		ops, err := cpuTargetOps(vm, id, o, target)
		if err != nil || len(ops) != 4 {
			t.Fatalf("target %d: %v", target, err)
		}
		for i, f := range []struct {
			path string
			v    any
		}{{"/metadata/uid", vm.UID}, {"/metadata/resourceVersion", vm.ResourceVersion}, {"/metadata/generation", vm.Generation}} {
			if ops[i].Op != patch.OpTest || ops[i].Path != f.path || !reflect.DeepEqual(ops[i].Value, f.v) {
				t.Fatal("missing binding", i)
			}
		}
		if ops[3].Op != patch.OpReplace || ops[3].Path != "/spec/guest/cpus/use" {
			t.Fatal("unexpected mutation")
		}
		raw, err := json.Marshal(ops[3].Value)
		var got vmv1.MilliCPU
		if err != nil || json.Unmarshal(raw, &got) != nil || uint32(got) != target || !reflect.DeepEqual(before, vm) {
			t.Fatal("target did not round trip", target)
		}
	}
}

func TestCPUOwnerRejectsUnsettledOrOtherBoot(t *testing.T) {
	vm, id, o := cpuPatchInput(t)
	for _, target := range []uint32{0, 249, 500, 2001} {
		if ops, err := cpuTargetOps(vm, id, o, target); err == nil || ops != nil {
			t.Fatal("invalid target accepted", target)
		}
	}
	for i, f := range []func(*runnercpu.Observation){
		func(v *runnercpu.Observation) { v.Generation-- }, func(v *runnercpu.Observation) { v.Identity.VMUID += "x" },
		func(v *runnercpu.Observation) { v.Pending = true }, func(v *runnercpu.Observation) { v.ObservedBootTimeNS = 0 },
		func(v *runnercpu.Observation) { v.NodeCommitment.CommittedMillicores-- }, func(v *runnercpu.Observation) { v.ObservationNonce = "" },
		func(v *runnercpu.Observation) { v.QuotaUS++ }, func(v *runnercpu.Observation) { v.CommittedMillicores++ },
	} {
		other := o
		f(&other)
		if ops, err := cpuTargetOps(vm, id, other, 625); err == nil || ops != nil {
			t.Fatal("invalid observation accepted", i)
		}
	}
}

func TestCPUOwnerConfirmsExactlyOneGeneration(t *testing.T) {
	vm, _, _ := cpuPatchInput(t)
	after := vm.DeepCopy()
	after.Generation++
	after.Spec.Guest.CPUs.Use = 625
	after.ResourceVersion += "b"
	if !cpuRequestStored(vm, after, 625) {
		t.Fatal("original intent not recognized")
	}
	for i, change := range []func(*vmv1.VirtualMachine){
		func(v *vmv1.VirtualMachine) { v.UID += "x" }, func(v *vmv1.VirtualMachine) { v.Generation++ },
		func(v *vmv1.VirtualMachine) { v.ResourceVersion = vm.ResourceVersion }, func(v *vmv1.VirtualMachine) { v.Status.Node += "x" },
		func(v *vmv1.VirtualMachine) { v.Status.PodName += "x" }, func(v *vmv1.VirtualMachine) { v.Spec.Guest.CPUs.Max++ },
		func(v *vmv1.VirtualMachine) {
			v.Spec.PodResources.Limits[core.ResourceMemory] = resource.MustParse("8Gi")
		},
	} {
		copy := after.DeepCopy()
		change(copy)
		if cpuRequestStored(vm, copy, 625) {
			t.Fatal("accepted collateral change", i)
		}
	}
}
