package journal

import (
	"context"
	"errors"
	"math"
	"reflect"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/util/patch"
)

// RequestCPU 保持启动时取得的 Runner 预留。只改变原 VM 的声明目标，后续仍由
// 原控制器按 VM generation 对同一 Runner 收敛。此 API 不证明实际配额已到位。
func (s *Store) RequestCPU(ctx context.Context, snapshot *Snapshot, actor Owner, instance control.Instance, sequence control.Uint64, observed runnercpu.Observation, target uint32) (int64, error) {
	if ctx == nil || s == nil || s.checked(snapshot) != nil || !snapshot.Dispatchable() || ctx.Err() != nil {
		return 0, errors.New("current CPU journal required")
	}
	state, vm := snapshot.model, snapshot.vm
	if actor.Validate() != nil || state.Owner != actor || sequence == 0 || state.Sequence != sequence ||
		state.VMUID != string(s.binding.VMUID) || state.Incarnation != s.binding.Incarnation ||
		instance.Validate() != nil || state.PGInstance == nil || *state.PGInstance != instance ||
		state.ResourceIdentity == nil || state.Active != nil || state.Migration != nil || state.RuntimeBinding != nil ||
		state.ServiceClosure != nil || state.InitialHeld == nil && state.BudgetHeld == nil && state.CapacityHeld == nil {
		return 0, errors.New("original idle CPU owner and admission required")
	}
	ops, err := cpuTargetOps(vm, instance, observed, target)
	if err != nil {
		return 0, err
	}
	current, err := s.write(ctx, ops, state, vm.Annotations[control.JournalAnnotation])
	if err != nil {
		return 0, err
	}
	if !cpuRequestStored(vm, current.vm, target) {
		return 0, &UnconfirmedWrite{Err: errors.New("CPU target generation or original runner changed")}
	}
	return current.vm.Generation, nil
}

// 仅由原 Owner 在重读独立选择证明、Lease 和日志后使用。UID 和 RV
// 使 Pod 替换、换主、内存操作和旧回包都不能重放这次选择。
func cpuTargetOps(vm *vmv1.VirtualMachine, instance control.Instance, o runnercpu.Observation, target uint32) ([]patch.Operation, error) {
	if vm == nil || vm.UID == "" || vm.Status.Node == "" || vm.DeletionTimestamp != nil || vm.ResourceVersion == "" || vm.Generation <= 0 || vm.Generation == math.MaxInt64 ||
		vm.Status.Phase != vmv1.VmRunning || vm.Status.RestartCount != 0 || vm.Status.PodName == "" || vm.Status.PodIP == "" ||
		vm.Spec.CpuScalingMode == nil || *vm.Spec.CpuScalingMode != vmv1.CpuScalingModeSysfs || vm.Annotations[control.JournalAnnotation] == "" ||
		o.Generation != vm.Generation || o.Pending || o.Validate() != nil || o.ObservedBootTimeNS == 0 || runnercpu.ValidateObservationNonce(o.ObservationNonce) != nil {
		return nil, errors.New("fresh running CPU identity required")
	}
	b := vm.Spec.DSGABootstrap
	if b == nil || !b.Ready || b.RuntimeContractVersion != vmv1.RuntimeContractFixedCPU ||
		instance.Validate() != nil || instance.VMUID != string(vm.UID) || instance.ComputeInstanceID != b.ComputeInstanceID ||
		o.Identity.ComputeInstanceID != b.ComputeInstanceID || o.Identity.Incarnation != b.Incarnation ||
		b.VMUID != string(vm.UID) || o.Identity.VMUID != b.VMUID {
		return nil, errors.New("CPU execution no longer matches owner")
	}
	maximum, runner, err := vm.Spec.DSGARuntimeCPUBudget()
	cpus := vm.Spec.Guest.CPUs
	quota, readErr := o.Millicores()
	if err != nil || readErr != nil || quota != uint32(cpus.Use) || quota != o.TargetMillicores || o.OnlineVCPUs != cpus.Use.RoundedUp() ||
		o.MaximumMillicores != maximum || o.CommittedMillicores != runner || o.NodeCommitment.CommittedMillicores < uint64(runner) ||
		target == quota || target < uint32(cpus.Min) || target > maximum {
		return nil, errors.New("CPU target exceeds original entitlement or current quota is unresolved")
	}
	return []patch.Operation{
		{Op: patch.OpTest, Path: "/metadata/uid", Value: vm.UID},
		{Op: patch.OpTest, Path: "/metadata/resourceVersion", Value: vm.ResourceVersion},
		{Op: patch.OpTest, Path: "/metadata/generation", Value: vm.Generation},
		{Op: patch.OpReplace, Path: "/spec/guest/cpus/use", Value: vmv1.MilliCPU(target)},
	}, nil
}

func cpuRequestStored(before, after *vmv1.VirtualMachine, target uint32) bool {
	if before == nil || after == nil || after.DeletionTimestamp != nil ||
		after.ResourceVersion == "" || after.ResourceVersion == before.ResourceVersion || after.UID != before.UID ||
		before.Namespace != after.Namespace || before.Name != after.Name || after.Generation != before.Generation+1 ||
		after.Status.Phase != before.Status.Phase || after.Status.RestartCount != before.Status.RestartCount || after.Status.PodName != before.Status.PodName ||
		after.Status.PodIP != before.Status.PodIP || after.Status.Node != before.Status.Node {
		return false
	}
	want := before.Spec
	want.Guest.CPUs.Use = vmv1.MilliCPU(target)
	return reflect.DeepEqual(want, after.Spec)
}
