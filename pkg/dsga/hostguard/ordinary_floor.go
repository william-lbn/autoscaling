package hostguard

import (
	"context"
	"fmt"
	"math"
	"slices"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// UpgradeOrdinaryPlacementFloor changes only the sequence and the protocol
// version. The original Owner supplies a complete authoritative Pod list; each
// version is read back before applying the original Node UID/RV CAS.
func (s *Store) UpgradeOrdinaryPlacementFloor(ctx context.Context, snapshot *Snapshot, podVersions map[string]string) (*Snapshot, error) {
	if snapshot == nil || snapshot.model.Binding != s.binding || snapshot.model.ProtocolVersion != 5 ||
		snapshot.model.Validate() != nil || snapshot.model.Sequence == math.MaxUint64 ||
		snapshot.model.Profile == nil || snapshot.model.Placements == nil || len(snapshot.model.Holds) != 0 ||
		podVersions == nil || len(*snapshot.model.Placements) != len(podVersions) {
		return nil, fmt.Errorf("ordinary placement transition requires all original v5 placements and no holds")
	}
	next := snapshot.model.Clone()
	for _, row := range *next.Placements {
		if row.Managed || row.VMUID != "" || row.VMName != "" || row.Incarnation != "" || row.Settled != nil || row.Barrier != nil || row.PodMemoryLimitBytes != 0 {
			return nil, fmt.Errorf("ordinary placement transition cannot represent a VM, settlement or barrier")
		}
		version := podVersions[row.PodUID]
		pod, err := s.core.Pods(row.Namespace).Get(ctx, row.PodName, metav1.GetOptions{})
		if err != nil || version == "" || pod.ResourceVersion != version || string(pod.UID) != row.PodUID ||
			pod.Namespace != row.Namespace || pod.Name != row.PodName || pod.Spec.NodeName != s.binding.NodeName ||
			!liveOrdinaryFloorPod(pod) {
			return nil, fmt.Errorf("original assigned ordinary Pod changed during placement transition")
		}
		limit, err := PodMemoryLimit(pod)
		if err != nil || limit != row.MemoryBytes || row.HostOverheadBytes != next.Profile.PodOverheadBytes {
			return nil, fmt.Errorf("original ordinary Pod hard limit or accounted overhead changed")
		}
	}
	actor, err := s.authorize(ctx, snapshot.node)
	if err != nil || actor != next.LeaseFloor {
		return nil, fmt.Errorf("ordinary placement transition requires original fenced Node owner")
	}
	next.ProtocolVersion = 10
	next.Sequence++
	return s.write(ctx, snapshot.node, next, false)
}

// The stop-source ordinaryPod helper intentionally accepts terminal Pods only.
func liveOrdinaryFloorPod(pod *core.Pod) bool {
	if pod.DeletionTimestamp != nil || pod.Status.Phase == core.PodSucceeded || pod.Status.Phase == core.PodFailed ||
		len(pod.Spec.Containers) == 0 || len(pod.Spec.EphemeralContainers) != 0 || len(pod.Status.EphemeralContainerStatuses) != 0 ||
		!slices.Contains(pod.Finalizers, PodProtectionFinalizer) {
		return false
	}
	if _, vm := vmv1.VirtualMachineOwnerForPod(pod); vm {
		return false
	}
	_, _, migration := vmv1.MigrationOwnerForPod(pod)
	return !migration
}
