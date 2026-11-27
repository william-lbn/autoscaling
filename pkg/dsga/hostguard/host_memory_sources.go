package hostguard

import (
	"context"
	"encoding/json"
	"fmt"

	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	core "k8s.io/api/core/v1"
	coreclient "k8s.io/client-go/kubernetes/typed/core/v1"
)

// PlanMemoryForPlacement是纯重建，不授予容量。向量只从原账本的同Pod行取得，
// 调用后仍必须核原Node UID/RV/Lease/Claim；不能从CM自报normal/huge回填计划。
func PlanMemoryForPlacement(plan Plan, row Placement) (Plan, error) {
	if !row.Managed || row.Namespace != plan.Namespace || row.VMName != plan.VMName || row.VMUID != plan.Request.Key.Instance.VMUID || row.Incarnation != plan.Incarnation || row.PodUID != plan.RunnerPodUID || row.HostOverheadBytes != plan.HostOverheadBytes || row.PodMemoryLimitBytes != plan.PodMemoryLimitBytes {
		return Plan{}, fmt.Errorf("Host plan changed original VM/Pod normal allocation binding")
	}
	derived := plan.clearHostMemory().withHostMemory(row)
	if !plan.memoryAxesZero() && plan != derived {
		return Plan{}, fmt.Errorf("Host plan changed original fixed physical envelope")
	}
	if _, err := derived.Bytes(); err != nil {
		return Plan{}, err
	}
	return derived, nil
}

// BindPlanMemory从本次真实原Node行绑定原向量。v12必须额外读取同UID/RV raw
// Pod，避免消费端typed1.31静默丢1.36新资源面；它不创建权威或抬Owner floor。
func BindPlanMemory(ctx context.Context, client coreclient.CoreV1Interface, node *core.Node, pod *core.Pod, plan Plan) (Plan, error) {
	if node == nil || pod == nil {
		return Plan{}, fmt.Errorf("original Node/Pod required for Host memory source")
	}
	var model Model
	if err := json.Unmarshal([]byte(node.Annotations[LedgerAnnotation]), &model); err != nil {
		return Plan{}, err
	}
	snapshot, err := inspect(node, model.Binding)
	if err != nil {
		return Plan{}, err
	}
	if model.ProtocolVersion != 12 {
		if !plan.memoryAxesZero() {
			return Plan{}, fmt.Errorf("historical original Node cannot provide a physical Host source")
		}
		return plan, nil
	}
	row, err := snapshot.model.Placement(plan.RunnerPodUID)
	if err != nil {
		return Plan{}, err
	}
	fresh, err := ReadResourceVerifiedPod(ctx, client, pod.Namespace, pod.Name)
	if err != nil || fresh.UID != pod.UID || fresh.ResourceVersion != pod.ResourceVersion {
		return Plan{}, fmt.Errorf("original raw Pod source changed during Host readback")
	}
	if row.Namespace != fresh.Namespace || row.PodName != fresh.Name || row.PodUID != string(fresh.UID) || fresh.Spec.NodeName != node.Name {
		return Plan{}, fmt.Errorf("Host physical source changed original Pod/Node identity")
	}
	if err = validatePlacementPodMemory(row, fresh); err != nil {
		return Plan{}, err
	}
	if err = model.CheckResourceCapacity(node); err != nil {
		return Plan{}, err
	}
	return PlanMemoryForPlacement(plan, row)
}

// ValidateHostReservationMemory将Host物理总额与Guest before/target区分。旧v2
// 逐字保留原normal总额；新v3每个轴必须等于原Node计划，不能用总和掩盖错池。
func ValidateHostReservationMemory(plan Plan, held budget.HostReservation) error {
	if plan.memoryAxesZero() {
		if held.ProtocolVersion != 2 || held.HostMemoryAccountingVersion != 0 || held.HostNormalReservedMemoryBytes != 0 || held.HostHugePageSizeBytes != 0 || held.HostHugeReservedMemoryBytes != 0 {
			return fmt.Errorf("historical Host source cannot acquire physical axes")
		}
	} else {
		if held.ProtocolVersion != 3 || held.HostMemoryAccountingVersion != plan.HostMemoryAccountingVersion || held.HostNormalReservedMemoryBytes != plan.HostNormalReservedMemoryBytes || held.HostHugePageSizeBytes != plan.HostHugePageSizeBytes || held.HostHugeReservedMemoryBytes != plan.HostHugeReservedMemoryBytes {
			return fmt.Errorf("Host source differs from original Node normal/full-huge vector")
		}
	}
	total, err := plan.PhysicalBytes()
	if err != nil || total != held.ReservedMemoryBytes {
		return fmt.Errorf("Host physical declaration total differs from original held envelope")
	}
	return nil
}
