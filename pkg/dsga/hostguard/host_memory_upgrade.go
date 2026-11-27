package hostguard

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"slices"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// InitializeMemoryAllocations为新的明确保护域写唯一Node CAS。全来源/平台屏障
// 仍须由原启动流程先完成；这个入口本身不认证没有在途外部bind/resize。
func (s *Store) InitializeMemoryAllocations(ctx context.Context, expectedVersion string, outside control.Uint64, profile Profile, placements []Placement, systemHugePools []HugePoolBytes) (*Snapshot, error) {
	if profile.Validate() != nil || profile.HostMemoryAccountingVersion != HostMemoryAccountingVersion || placements == nil || systemHugePools == nil || validateHugePools(systemHugePools, true) != nil {
		return nil, fmt.Errorf("explicit complete original physical memory profile required")
	}
	rows := clonePlacements(&placements)
	pools := slices.Clone(systemHugePools)
	for _, row := range *rows {
		if err := s.verifyMemoryPlacement(ctx, row); err != nil {
			return nil, err
		}
	}
	return s.initialize(ctx, expectedVersion, outside, &profile, rows, &pools)
}
func (s *Store) verifyMemoryPlacement(ctx context.Context, row Placement) error {
	if row.HostMemory == nil || row.HostMemory.Validate() != nil {
		return fmt.Errorf("explicit original physical allocation source required")
	}
	pod, err := ReadResourceVerifiedPod(ctx, s.core, row.Namespace, row.PodName)
	if err != nil {
		return err
	}
	if string(pod.UID) != row.PodUID || pod.DeletionTimestamp != nil || pod.Spec.NodeName != "" && pod.Spec.NodeName != s.binding.NodeName {
		return fmt.Errorf("original physical allocation Pod is missing, replaced or moved")
	}
	if row.VMUID != "" {
		o := metav1.GetControllerOf(pod)
		if len(pod.OwnerReferences) != 1 || o == nil || o.APIVersion != "vm.neon.tech/v1" || o.Kind != "VirtualMachine" || o.Name != row.VMName || string(o.UID) != row.VMUID {
			return fmt.Errorf("original physical allocation VM controller changed")
		}
	}
	if err = validatePlacementPodMemory(row, pod); err != nil {
		return err
	}
	if floor, err := PodMemoryLimit(pod); err != nil || row.Managed && floor != row.PodMemoryLimitBytes || !row.Managed && floor != row.MemoryBytes {
		return fmt.Errorf("complete original Pod normal hardlimit differs from frozen allocation")
	}
	cpu, err := PodCPURequest(pod)
	if err != nil || row.CPUAccountingVersion != CPUAccountingVersion || row.CommittedCPUMillicores < cpu {
		return fmt.Errorf("complete original Pod CPU commitment is not covered")
	}
	return nil
}

// UpgradeMemoryAccounting只由原Node Owner在全量原来源重读后显式升级11→12，
// 不改变任何旧VM页型、CPU/内存、Hold/Claim/Barrier或Origin。未知不补零。
func (s *Store) UpgradeMemoryAccounting(ctx context.Context, snapshot *Snapshot, profile Profile, placements []Placement, systemHugePools []HugePoolBytes) (*Snapshot, error) {
	if snapshot == nil || snapshot.model.Binding != s.binding || snapshot.model.ProtocolVersion != 11 || snapshot.model.Profile == nil || snapshot.model.Profile.HostMemoryAccountingVersion != 0 || profile.HostMemoryAccountingVersion != HostMemoryAccountingVersion || profile.Validate() != nil || placements == nil || snapshot.model.Placements == nil || len(placements) != len(*snapshot.model.Placements) || systemHugePools == nil || validateHugePools(systemHugePools, true) != nil {
		return nil, fmt.Errorf("memory upgrade requires complete original v11 source snapshot")
	}
	oldProfile := profile
	oldProfile.HostMemoryAccountingVersion = 0
	if oldProfile != *snapshot.model.Profile {
		return nil, fmt.Errorf("memory upgrade cannot change the original CPU/profile domain")
	}
	actor, err := s.authorize(ctx, snapshot.node)
	if err != nil || actor != snapshot.model.LeaseFloor {
		return nil, fmt.Errorf("memory upgrade requires original fenced Node Owner")
	}
	next := snapshot.model.Clone()
	for i, old := range *next.Placements {
		var candidate *Placement
		for j := range placements {
			if placements[j].PodUID == old.PodUID {
				if candidate != nil {
					return nil, fmt.Errorf("duplicate original physical allocation source")
				}
				candidate = &placements[j]
			}
		}
		if candidate == nil || candidate.HostMemory == nil || candidate.HostMemory.Kind != HostMemoryNormal {
			return nil, fmt.Errorf("old placement cannot change page type during accounting upgrade")
		}
		compare := *candidate
		compare.HostMemory = nil
		if !reflect.DeepEqual(compare, old) {
			return nil, fmt.Errorf("memory upgrade changed original allocation, settlement or barrier")
		}
		if err = s.verifyMemoryPlacement(ctx, *candidate); err != nil {
			return nil, err
		}
		(*next.Placements)[i].HostMemory = cloneHostMemory(candidate.HostMemory)
	}
	if next.Sequence == control.Uint64(math.MaxUint64) {
		return nil, fmt.Errorf("original Node sequence exhausted")
	}
	pools := slices.Clone(systemHugePools)
	next.SystemHugePools = &pools
	next.Profile = &profile
	next.ProtocolVersion = 12
	next.Sequence++
	if err = next.Validate(); err != nil {
		return nil, err
	}
	if err = next.CheckResourceCapacity(snapshot.node); err != nil {
		return nil, err
	}
	return s.write(ctx, snapshot.node, next, false)
}
