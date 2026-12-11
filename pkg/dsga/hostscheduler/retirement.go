package hostscheduler

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"slices"

	core "k8s.io/api/core/v1"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"github.com/neondatabase/autoscaling/pkg/util/patch"
)

// protectPod在调度成功前保存对象保护，保证删除请求先停容器，再由节点owner
// 结清容量，最后才允许原Pod消失。对原UID/RV做条件PATCH并真实GET恢复未知；
// 不把内存副本中的VM资源传播注解写回或用Patch响应当作容量授予。
func (s *Service) protectPod(ctx context.Context, pod *core.Pod) (*core.Pod, error) {
	if slices.Contains(pod.Finalizers, hostguard.PodProtectionFinalizer) {
		return pod, nil
	}
	finalizers := append(slices.Clone(pod.Finalizers), hostguard.PodProtectionFinalizer)
	ops := patch.JSONPatch{{Op: patch.OpTest, Path: "/metadata/uid", Value: pod.UID}, {Op: patch.OpTest, Path: "/metadata/resourceVersion", Value: pod.ResourceVersion}, {Op: patch.OpAdd, Path: "/metadata/finalizers", Value: finalizers}}
	raw, err := json.Marshal(ops)
	if err != nil {
		return nil, err
	}
	_, writeErr := s.core.Pods(pod.Namespace).Patch(ctx, pod.Name, types.JSONPatchType, raw, metav1.PatchOptions{})
	actual, err := s.core.Pods(pod.Namespace).Get(ctx, pod.Name, metav1.GetOptions{})
	if err != nil {
		return nil, errors.Join(writeErr, err)
	}
	if actual.UID != pod.UID || actual.ResourceVersion == "" || actual.DeletionTimestamp != nil || !slices.Contains(actual.Finalizers, hostguard.PodProtectionFinalizer) {
		if apierrors.IsForbidden(writeErr) || apierrors.IsUnauthorized(writeErr) {
			return nil, fmt.Errorf("original Pod allocation protection is unconfirmed: scheduler lacks permission to persist Pod protection: patch pods in namespace %q (Pod %q)", pod.Namespace, pod.Name)
		}
		return nil, fmt.Errorf("original Pod allocation protection is unconfirmed")
	}
	canonical := pod.DeepCopy()
	canonical.ResourceVersion, canonical.Finalizers = actual.ResourceVersion, slices.Clone(actual.Finalizers)
	return canonical, nil
}

func (s *Service) terminalRunner(ctx context.Context, d domain, pod *core.Pod, p hostguard.Placement, expected *hostguard.Retirement) (budget.ObjectRef, budget.ObjectRef, string, error) {
	var none budget.ObjectRef
	binding := journal.Binding{Namespace: p.Namespace, Name: p.VMName, VMUID: types.UID(p.VMUID), Incarnation: p.Incarnation}
	vm, err := s.vm.NeonvmV1().VirtualMachines(p.Namespace).Get(ctx, p.VMName, metav1.GetOptions{})
	if err != nil {
		return none, none, "", err
	}
	if vm.UID != binding.VMUID || vm.Spec.DSGABootstrap == nil || vm.Spec.DSGABootstrap.Incarnation != p.Incarnation || vm.ResourceVersion == "" {
		return none, none, "", fmt.Errorf("retiring Runner original VM changed")
	}
	birthCM, err := s.core.ConfigMaps(p.Namespace).Get(ctx, vmguard.BindingName(binding), metav1.GetOptions{})
	if apierrors.IsNotFound(err) {
		return none, none, "", fmt.Errorf("%w: %w", errRunnerBirthAbsent, err)
	}
	if err != nil {
		return none, none, "", err
	}
	var original *budget.ObjectRef
	if expected != nil {
		original = expected.RunnerBirth
	}
	birth, ref, err := vmguard.InspectBirthForExit(birthCM, binding, original)
	if err != nil {
		return none, none, "", err
	}
	if birth.Identity.RunnerPodUID != p.PodUID || birth.Identity.NodeUID != string(d.config.Binding.NodeUID) || pod.Spec.RestartPolicy != core.RestartPolicyNever {
		return none, none, "", fmt.Errorf("original stopped Runner Pod/Node/restart policy differs")
	}
	waitName, stoppedName := vmguard.ExitClaimName(binding, birth), vmguard.StoppedPodClaimName(binding, birth)
	selected := waitName
	if expected != nil {
		if expected.RunnerExit == nil || expected.RunnerExit.Name != waitName && expected.RunnerExit.Name != stoppedName {
			return none, none, "", fmt.Errorf("original Runner retirement source kind changed")
		}
		selected = expected.RunnerExit.Name
	}
	exitCM, err := s.core.ConfigMaps(p.Namespace).Get(ctx, selected, metav1.GetOptions{})
	// 仅首次选择且真实404表示尚无Wait来源时，允许独立的整Pod终态来源。
	// 网络错误/坏来源/已选择UID丢失绝不降级。选择一经原Pod WAL保存，迟到
	// Wait也不能替换它；后续每次重新核完整原Pod终态及同一不可变来源UID。
	if apierrors.IsNotFound(err) && expected == nil {
		exitCM, err = vmguard.PublishStoppedPod(ctx, s.core, binding, birth, ref, pod)
		selected = stoppedName
	}
	if err != nil {
		return none, none, "", err
	}
	var containerID string
	if selected == stoppedName {
		stopped, err := vmguard.InspectStoppedPod(exitCM, binding, birth, ref, pod)
		if err != nil {
			return none, none, "", err
		}
		containerID = stopped.ContainerID
	} else {
		exited, err := vmguard.InspectProcessExit(exitCM, binding, birth, ref)
		if err != nil {
			return none, none, "", err
		}
		containerID = exited.ContainerID
	}
	// 来源可以是同一Start/Wait的v1、原调用证实未Start的v2、同flock
	// 阻止尚未登记launch的v3，或上面独立的整Pod终态封存。校验器按来源
	// 拒绝伪造PID/启动；任何一种都不能跳过整Pod终态，
	// 也不能收养另一个容器/重启代次来归还原Node成本。
	matched := false
	for _, status := range pod.Status.ContainerStatuses {
		if status.Name == "neonvm-runner" && status.RestartCount == 0 && status.ContainerID == containerID {
			matched = true
		}
	}
	if !matched {
		return none, none, "", fmt.Errorf("original stopped Runner container differs from launch/termination proof")
	}
	exitRef := budget.ObjectRef{Name: exitCM.Name, UID: string(exitCM.UID)}
	digest := vmguard.SourceDigest([]byte(exitCM.Data[vmguard.ClaimKey]))
	if expected != nil && (expected.RunnerExit == nil || *expected.RunnerExit != exitRef || expected.RunnerExitSHA != digest) {
		return none, none, "", fmt.Errorf("original immutable Runner exit source changed")
	}
	return ref, exitRef, digest, nil
}

func (s *Service) persistRetirement(ctx context.Context, pod *core.Pod, r hostguard.Retirement) (*core.Pod, error) {
	raw, err := json.Marshal(r)
	if err != nil {
		return nil, err
	}
	annotations := map[string]string{}
	for k, v := range pod.Annotations {
		annotations[k] = v
	}
	annotations[hostguard.RetirementAnnotation] = string(raw)
	ops := patch.JSONPatch{{Op: patch.OpTest, Path: "/metadata/uid", Value: pod.UID}, {Op: patch.OpTest, Path: "/metadata/resourceVersion", Value: pod.ResourceVersion}, {Op: patch.OpAdd, Path: "/metadata/annotations", Value: annotations}}
	body, err := json.Marshal(ops)
	if err != nil {
		return nil, err
	}
	_, writeErr := s.core.Pods(pod.Namespace).Patch(ctx, pod.Name, types.JSONPatchType, body, metav1.PatchOptions{})
	actual, err := s.core.Pods(pod.Namespace).Get(ctx, pod.Name, metav1.GetOptions{})
	if err != nil {
		return nil, errors.Join(writeErr, err)
	}
	if actual.UID != pod.UID || actual.ResourceVersion == "" || actual.Annotations[hostguard.RetirementAnnotation] != string(raw) {
		if writeErr != nil {
			return nil, fmt.Errorf("original Pod retirement intent is unconfirmed: %w", writeErr)
		}
		return nil, fmt.Errorf("original Pod retirement intent is unconfirmed")
	}
	return actual, nil
}

// VM锚点必须先于Pod保护移除；否则GC可在Controller读取前删除原Pod，造成
// 已结清事实丢失。只在原UID/同incarnation写同一原文，不覆盖其他boot锚点。
// 这属于关闭元数据，不改VM操作WAL/Outcome；Agent仍不得把停止当成功resize。
func (s *Service) recordVMRetirement(ctx context.Context, r hostguard.Retirement) error {
	p := r.Placement
	vm, err := s.vm.NeonvmV1().VirtualMachines(p.Namespace).Get(ctx, p.VMName, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if string(vm.UID) != p.VMUID || vm.ResourceVersion == "" || vm.Spec.DSGABootstrap == nil || vm.Spec.DSGABootstrap.Incarnation != p.Incarnation {
		return fmt.Errorf("retiring original VM identity changed")
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return err
	}
	if r.UnpublishedBootOnly() && (!r.AllowsOriginalVMClosure(vm) || vmguard.SourceDigest([]byte(vm.Annotations[control.JournalAnnotation])) != r.UnpublishedJournalDigest()) {
		return fmt.Errorf("pre-birth original VM journal changed before closing anchor")
	}
	if prior := vm.Annotations[hostguard.VMRetirementAnnotation]; prior != "" {
		if prior != string(raw) {
			return fmt.Errorf("original VM retains another retirement; controlled recovery required")
		}
		return nil
	}
	annotations := map[string]string{}
	for k, v := range vm.Annotations {
		annotations[k] = v
	}
	annotations[hostguard.VMRetirementAnnotation] = string(raw)
	ops := patch.JSONPatch{{Op: patch.OpTest, Path: "/metadata/uid", Value: vm.UID}, {Op: patch.OpTest, Path: "/metadata/resourceVersion", Value: vm.ResourceVersion}, {Op: patch.OpAdd, Path: "/metadata/annotations", Value: annotations}}
	body, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	_, writeErr := s.vm.NeonvmV1().VirtualMachines(p.Namespace).Patch(ctx, p.VMName, types.JSONPatchType, body, metav1.PatchOptions{})
	actual, err := s.vm.NeonvmV1().VirtualMachines(p.Namespace).Get(ctx, p.VMName, metav1.GetOptions{})
	if err != nil {
		return errors.Join(writeErr, err)
	}
	if actual.UID != vm.UID || actual.ResourceVersion == "" || actual.Annotations[hostguard.VMRetirementAnnotation] != string(raw) {
		return fmt.Errorf("original VM retirement anchor is unconfirmed")
	}
	return nil
}

// retirePod是实际节点owner循环的明确停止结清。顺序固定为原Node快照/fence
// →原终态Pod/VM/Runner关闭来源→Pod关闭意图持久→来源重读→同Node CAS→
// 再确认原Node/来源→移除Pod保护。任一未知不删来源/不按超时释放；可能已发
// 的旧Resize仍保留原VM/Runner WAL，Guest停止不冒充该动作Completed。
func (s *Service) retirePod(ctx context.Context, d domain, expected *core.Pod) error {
	n, err := d.store.Load(ctx)
	if err != nil {
		return err
	}
	n, err = d.store.Fence(ctx, n)
	if err != nil {
		return err
	}
	pod, err := s.core.Pods(expected.Namespace).Get(ctx, expected.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	_, hasVMOwner := vmv1.VirtualMachineOwnerForPod(pod)
	// 与allocation保持同一原分类：已绑定普通Pod可由默认调度器创建，
	// VM/未绑定Pod仍须属于原调度域；重读时原scheduler不得漂移。
	foreignScheduler := pod.Spec.SchedulerName != d.config.Profile.SchedulerName && (pod.Spec.NodeName == "" || hasVMOwner)
	if pod.UID != expected.UID || pod.Spec.NodeName != d.config.Binding.NodeName || pod.Spec.SchedulerName != expected.Spec.SchedulerName || foreignScheduler {
		return fmt.Errorf("original terminal Pod placement changed")
	}
	hash, terminalErr := hostguard.TerminalPodDigest(pod)
	r, err := hostguard.InspectRetirement(pod)
	if pod.Annotations[hostguard.RetirementAnnotation] == "" {
		p, loadErr := n.State().Placement(string(pod.UID))
		if loadErr != nil {
			return loadErr
		}
		r = hostguard.Retirement{ProtocolVersion: 1, Binding: d.config.Binding, Origin: n.State().Origin, BeforeSequence: n.State().Sequence, Placement: p, TerminalSHA256: hash, RunnerBirth: nil, RunnerExit: nil, RunnerExitSHA: ""}
		if p.Managed {
			birth, exit, digest, sourceErr := s.terminalRunner(ctx, d, pod, p, nil)
			if errors.Is(sourceErr, errRunnerBirthAbsent) {
				if terminalErr == nil {
					r.ProtocolVersion = 3
				} else {
					ref, err := d.store.ReadManagedPreBirthStop(ctx, n, pod, p, nil)
					if err != nil {
						return err
					}
					r.ProtocolVersion, r.TerminalSHA256, r.ManagedPreBirthStopSource = 4, ref.SHA256, &ref
					if hostguard.FirstInitStartError(pod, p) {
						r.ProtocolVersion = hostguard.FirstInitStopRetirement
					}
				}
				source, err := s.preBirthTerminal(ctx, pod, p, nil, r.ProtocolVersion)
				if err != nil {
					return err
				}
				r.PreBirth = &source
			} else if terminalErr != nil && pod.Annotations[hostguard.UnpublishedBootStopSourceAnnotation] != "" {
				nodeStop, err := d.store.ReadUnpublishedBootStop(ctx, n, pod, p, nil)
				if err != nil {
					return err
				}
				birth, source, err := s.registeredUnpublishedTerminal(ctx, d, pod, p, nil, nodeStop)
				if err != nil {
					return err
				}
				r.ProtocolVersion, r.TerminalSHA256, r.RunnerBirth, r.UnpublishedBoot = 5, nodeStop.SHA256, &birth, &source
			} else if sourceErr != nil {
				return sourceErr
			} else if terminalErr != nil {
				return terminalErr
			} else {
				r.RunnerBirth, r.RunnerExit, r.RunnerExitSHA = &birth, &exit, digest
			}
		} else if terminalErr != nil {
			ref, sourceErr := d.store.ReadOrdinaryStop(ctx, n, pod, p, nil)
			if sourceErr != nil {
				return sourceErr
			}
			r.ProtocolVersion, r.TerminalSHA256, r.OrdinaryStopSource = 2, ref.SHA256, &ref
		}
		if err := r.Validate(); err != nil {
			return err
		}
		pod, err = s.persistRetirement(ctx, pod, r)
		if err != nil {
			return err
		}
	} else if err != nil {
		return err
	}
	if r.Binding != d.config.Binding || r.Origin != n.State().Origin {
		return fmt.Errorf("retirement belongs to another original Node domain")
	}
	if !slices.Contains(pod.Finalizers, hostguard.PodProtectionFinalizer) {
		return d.store.InspectRetiredPodWithSource(ctx, n, pod)
	}
	if r.Placement.Managed {
		if err := s.verifyTerminalRunner(ctx, d, pod, r); err != nil {
			return err
		}
	}
	if _, err := d.store.Retire(ctx, n, r); err != nil {
		return err
	}
	// 最终GET不能用CAS返回对象替代。回复丢失后下一轮按同一意图恢复；
	// 首次CAS升级v5使旧调度程序拒绝，新程序也须重读终态原Pod再授予。
	confirmed, err := d.store.Load(ctx)
	if err != nil {
		return err
	}
	confirmed, err = d.store.Fence(ctx, confirmed)
	if err != nil {
		return err
	}
	pod, err = s.core.Pods(pod.Namespace).Get(ctx, pod.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if err := d.store.InspectRetiredPodWithSource(ctx, confirmed, pod); err != nil {
		return err
	}
	if r.Placement.Managed {
		if err := s.verifyTerminalRunner(ctx, d, pod, r); err != nil {
			return err
		}
		if err := s.recordVMRetirement(ctx, r); err != nil {
			return err
		}
	}
	finalizers := slices.DeleteFunc(slices.Clone(pod.Finalizers), func(f string) bool { return f == hostguard.PodProtectionFinalizer })
	ops := patch.JSONPatch{{Op: patch.OpTest, Path: "/metadata/uid", Value: pod.UID}, {Op: patch.OpTest, Path: "/metadata/resourceVersion", Value: pod.ResourceVersion}, {Op: patch.OpReplace, Path: "/metadata/finalizers", Value: finalizers}}
	body, err := json.Marshal(ops)
	if err != nil {
		return err
	}
	_, err = s.core.Pods(pod.Namespace).Patch(ctx, pod.Name, types.JSONPatchType, body, metav1.PatchOptions{})
	return err
}
