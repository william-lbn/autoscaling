package controllers

import (
	"context"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	meta "k8s.io/apimachinery/pkg/api/meta"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"time"
)

// fenceLegacyMigrationSource只封原迁移已经撤销执行资格的旧生命周期。它不
// 承担Owner、不重建WAL、不动Node/持有，不将target伪装成普通source启动。
// 每次直接GET原VM，不能让旧cache在源已封存后再起可执行QEMU。
func (r *VMReconciler) fenceLegacyMigrationSource(ctx context.Context, vm *vmv1.VirtualMachine) (bool, error) {
	if vm == nil || vm.Spec.DSGABootstrap == nil || !vm.Spec.DSGABootstrap.Ready {
		return false, nil
	}
	if r.APIReader == nil {
		return false, fmt.Errorf("original direct migration execution reader required")
	}
	readCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	fresh := new(vmv1.VirtualMachine)
	if err := r.APIReader.Get(readCtx, client.ObjectKeyFromObject(vm), fresh); err != nil {
		return false, err
	}
	if fresh.UID != vm.UID || fresh.DeletionTimestamp != nil || fresh.Spec.DSGABootstrap == nil || fresh.Spec.DSGABootstrap.Incarnation != vm.Spec.DSGABootstrap.Incarnation {
		return false, fmt.Errorf("original VM changed while reading durable migration fence")
	}
	// 历史未出现新迁移的VM继续原流程；实际新Runner的原journal/出生门仍
	// 独立核验。已出现但损坏的WAL绝不能被当成没有no-resume。
	if fresh.Annotations[control.JournalAnnotation] == "" {
		return false, nil
	}
	binding := journal.Binding{Namespace: fresh.Namespace, Name: fresh.Name, VMUID: fresh.UID, Incarnation: fresh.Spec.DSGABootstrap.Incarnation}
	snapshot, err := journal.Inspect(fresh, binding)
	if err != nil {
		return false, err
	}
	state := snapshot.State()
	if state.Migration == nil || state.Migration.SourceNoResumeIntentSequence == 0 {
		return false, nil
	}
	// 受控target需走专门的原生handoff/状态更新路径。本Legacy入口既不能
	// 回源，也不能因target丢失或Controller重启自行生成一个新target。
	meta.SetStatusCondition(&vm.Status.Conditions, metav1.Condition{Type: "DSGACPUEntitlementReady", Status: metav1.ConditionFalse, ObservedGeneration: fresh.Generation, Reason: "OriginalMigrationExecutionFenced", Message: "原迁移已持久撤销源恢复资格；等待已授权目标原生交接"})
	meta.SetStatusCondition(&vm.Status.Conditions, metav1.Condition{Type: typeAvailableVirtualMachine, Status: metav1.ConditionFalse, ObservedGeneration: fresh.Generation, Reason: "OriginalMigrationExecutionFenced", Message: "原源不可重建或恢复，目标只能按原交接继续"})
	return true, nil
}
