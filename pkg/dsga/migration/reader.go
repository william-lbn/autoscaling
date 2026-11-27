// Package migration提供原产品迁移的只读WAL状态。此状态不是QMP/预算/路由
// 授权；Completed后CP仍须同一公开SQL入口的数据/WAL/连接恢复验收。
package migration

import (
	"context"
	"errors"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	vmtyped "github.com/neondatabase/autoscaling/neonvm/client/clientset/versioned/typed/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
	"reflect"
	"time"
)

var ErrPending = errors.New("original migration state changed or is not yet accepted")

type Reader struct {
	core coreclient.CoreV1Interface
	vms  vmtyped.NeonvmV1Interface
}

func New(coreClient coreclient.CoreV1Interface, vms vmtyped.NeonvmV1Interface) (*Reader, error) {
	if coreClient == nil || vms == nil {
		return nil, fmt.Errorf("original migration API readers required")
	}
	return &Reader{core: coreClient, vms: vms}, nil
}

// Observe只能按可信原binding和已实际读回的CRD UID查询，不接受任意URL、
// Source、目标Node、回执或Owner。无已接受WAL只是AwaitingOwner，不是NoEffect。
// 整体12秒/每次一次，无透明重试；旧CRD.status和旧Condition均不参与结论。
func (r *Reader) Observe(ctx context.Context, binding journal.Binding, migrationName string, expectedMigrationUID types.UID) (*vmv1.DSGAMigrationStatus, error) {
	if r == nil || r.core == nil || r.vms == nil || control.ValidateID(binding.Namespace, "namespace") != nil || control.ValidateID(binding.Name, "VM") != nil || control.ValidateID(string(binding.VMUID), "VM UID") != nil || control.ValidateIncarnation(binding.Incarnation) != nil || control.ValidateID(migrationName, "migration") != nil || control.ValidateID(string(expectedMigrationUID), "actual migration UID") != nil {
		return nil, fmt.Errorf("complete original VM/CRD identity required")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	vm, err := r.vms.VirtualMachines(binding.Namespace).Get(ctx, binding.Name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if vm.UID != binding.VMUID || vm.DeletionTimestamp != nil || vm.ResourceVersion == "" || vm.Spec.DSGABootstrap == nil || !vm.Spec.DSGABootstrap.Ready || vm.Spec.DSGABootstrap.Incarnation != binding.Incarnation {
		return nil, fmt.Errorf("original migration VM is missing, replaced or deleting")
	}
	crd, err := r.vms.VirtualMachineMigrations(binding.Namespace).Get(ctx, migrationName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if crd.UID != expectedMigrationUID || crd.ResourceVersion == "" || crd.DeletionTimestamp != nil || crd.Spec.DSGA == nil || crd.Spec.DSGA.Validate() != nil || crd.Spec.VmName != binding.Name || crd.Spec.AllowPostCopy {
		return nil, fmt.Errorf("original immutable precopy migration CRD changed")
	}
	request := *crd.Spec.DSGA
	name, err := request.MigrationName()
	owner := metav1.GetControllerOf(crd)
	if err != nil || name != migrationName || request.VMUID != string(binding.VMUID) || request.Incarnation != binding.Incarnation || request.ComputeInstanceID != vm.Spec.DSGABootstrap.ComputeInstanceID || len(crd.OwnerReferences) != 1 || owner == nil || owner.APIVersion != "vm.neon.tech/v1" || owner.Kind != "VirtualMachine" || owner.Name != binding.Name || owner.UID != binding.VMUID {
		return nil, fmt.Errorf("migration CRD changed original VM/Compute/controller")
	}
	snapshot, err := journal.Inspect(vm, binding)
	if err != nil {
		return nil, err
	}
	status := &vmv1.DSGAMigrationStatus{ProtocolVersion: 1, OperationUUID: request.OperationUUID, RequestID: request.RequestID, MigrationUID: string(crd.UID), Stage: vmv1.DSGAMigrationAwaitingOwner, Reason: "AwaitingOriginalOwner", SourceBirth: request.SourceBirth}
	model := snapshot.State()
	if op := model.Migration; op != nil {
		if op.Migration.Name != migrationName || op.Migration.UID != string(expectedMigrationUID) || op.Request != request {
			return status, ErrPending
		}
		status.AcceptedVMGeneration = op.Source.VMGeneration
		status.SourceNoResume = op.SourceExit != nil
		status.TargetMayHaveRun = op.TargetMayHaveRunSequence != 0
		if op.Target != nil {
			ref := op.Target.Birth
			status.TargetBirth = &ref
		}
		switch {
		case op.CompletedSequence != 0:
			// 完成只表示原Owner记录的完整交接链；这里额外核目标当前原对象仍在，
			// 不能据Status释放资源或将它代替新的CPU/Root及真实SQL检查。
			if err := r.currentTarget(ctx, binding, model); err != nil {
				return status, err
			}
			status.Stage = vmv1.DSGAMigrationCompleted
			status.Reason = "OriginalHandoffRecordedAwaitingSQLAcceptance"
			status.ReadyForSQLAcceptance = true
		case model.RuntimeBinding != nil:
			status.Stage = vmv1.DSGAMigrationAwaitingSourceExit
			status.Reason = "OriginalRuntimeReboundSourceRetirementPending"
		case op.TargetMayHaveRunSequence != 0:
			status.Stage = vmv1.DSGAMigrationRebinding
			status.Reason = "TargetMayHaveRunNeverReturnToSource"
		case op.SourceExit != nil:
			status.Stage = vmv1.DSGAMigrationSourceStopped
			status.Reason = "OriginalSourceUniqueWaitSealed"
		case op.SourceNoResumeIntentSequence != 0:
			status.Stage = vmv1.DSGAMigrationPreparing
			status.Reason = "OriginalSourceNoResumeIntentAwaitingActualExit"
		case op.Target != nil:
			status.Stage = vmv1.DSGAMigrationTargetPaused
			status.Reason = "OriginalPausedTargetRecorded"
		case op.TargetHold != nil:
			status.Stage = vmv1.DSGAMigrationTargetReserved
			status.Reason = "OriginalTargetMaximumHoldRecorded"
		default:
			status.Stage = vmv1.DSGAMigrationPreparing
			status.Reason = "OriginalOwnerAccepted"
		}
	}
	// 元数据心跳或其它合法写可以让下一次正常轮询重读；本次不隐藏窗口，
	// 不能把不同VM RV/新CRD UID拼成一份本次状态。
	latestVM, err := r.vms.VirtualMachines(binding.Namespace).Get(ctx, binding.Name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	latestCRD, err := r.vms.VirtualMachineMigrations(binding.Namespace).Get(ctx, migrationName, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if latestVM.UID != vm.UID || latestVM.ResourceVersion != vm.ResourceVersion || latestVM.DeletionTimestamp != nil || !reflect.DeepEqual(latestVM.Spec, vm.Spec) || latestVM.Annotations[control.JournalAnnotation] != vm.Annotations[control.JournalAnnotation] || latestCRD.UID != crd.UID || latestCRD.DeletionTimestamp != nil || !reflect.DeepEqual(latestCRD.Spec, crd.Spec) {
		return status, ErrPending
	}
	return status, nil
}
func (r *Reader) currentTarget(ctx context.Context, binding journal.Binding, model journal.Model) error {
	b := model.RuntimeBinding
	if b == nil || model.Migration == nil || model.Migration.TargetHold == nil {
		return ErrPending
	}
	pod, err := r.core.Pods(binding.Namespace).Get(ctx, b.CurrentRunnerPod.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if string(pod.UID) != b.CurrentRunnerPod.UID || pod.ResourceVersion == "" || pod.DeletionTimestamp != nil || pod.Status.Phase != core.PodRunning || pod.Spec.NodeName != b.CurrentNode.Name {
		return ErrPending
	}
	node, err := r.core.Nodes().Get(ctx, b.CurrentNode.Name, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if string(node.UID) != b.CurrentNode.UID || node.ResourceVersion == "" || node.DeletionTimestamp != nil {
		return ErrPending
	}
	// 此处只核引用身份与immutable；真正内容/Node承诺由原Host/Runner读者
	// 在每次实际执行及新路由发布前分别认证，不能让这个API自授native资格。
	for _, ref := range []struct{ name, uid string }{{b.Handoff.Name, b.Handoff.UID}, {model.Migration.TargetHold.Claim.Name, model.Migration.TargetHold.Claim.UID}, {b.CurrentBirth.Name, b.CurrentBirth.UID}} {
		cm, err := r.core.ConfigMaps(binding.Namespace).Get(ctx, ref.name, metav1.GetOptions{})
		if err != nil {
			return err
		}
		if string(cm.UID) != ref.uid || cm.ResourceVersion == "" || cm.DeletionTimestamp != nil || cm.Immutable == nil || !*cm.Immutable {
			return ErrPending
		}
	}
	return nil
}
