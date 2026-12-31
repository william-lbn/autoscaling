package hostscheduler

import (
	"context"
	"fmt"
	"reflect"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kuberesource "k8s.io/kubernetes/pkg/api/v1/resource"
)

func validateHostMemoryConfig(n NodeConfig) error {
	switch n.Profile.HostMemoryAccountingVersion {
	case 0:
		if n.SystemHugePools != nil || n.MemoryAccountingUpgradeMode != "" || n.KubernetesBudget != nil && n.KubernetesBudget.ProtocolVersion == 3 {
			return fmt.Errorf("historical domain cannot acquire physical memory configuration")
		}
	case hostguard.HostMemoryAccountingVersion:
		if n.SystemHugePools == nil || *n.SystemHugePools == nil || n.KubernetesBudget == nil || n.KubernetesBudget.ProtocolVersion != 3 || n.MemoryAccountingUpgradeMode != "" && n.MemoryAccountingUpgradeMode != MemoryAccountingUpgradeSnapshot {
			return fmt.Errorf("physical domain requires explicit system hstates, policy3 and controlled original upgrade")
		}
	default:
		return fmt.Errorf("unknown Host memory accounting version")
	}
	return nil
}
func (s *Service) readAllocationPod(ctx context.Context, n NodeConfig, namespace, name string) (*core.Pod, error) {
	if n.Profile.HostMemoryAccountingVersion == hostguard.HostMemoryAccountingVersion {
		return hostguard.ReadResourceVerifiedPod(ctx, s.core, namespace, name)
	}
	return s.core.Pods(namespace).Get(ctx, name, metav1.GetOptions{})
}

// deriveHostMemoryAllocation从真实VM/完整Pod分别构造Guest容量和Host向量。
// 原Pod全部init/sidecar/overhead使用完整helper，绝不拿Runner一容器代替整Pod。
func deriveHostMemoryAllocation(n NodeConfig, pod *core.Pod, vm *vmv1.VirtualMachine, row *hostguard.Placement) error {
	hugeVM := vm != nil && vm.Spec.DSGABootstrap != nil && vm.Spec.DSGABootstrap.RuntimeContractVersion == vmv1.RuntimeContractHostHuge
	if n.Profile.HostMemoryAccountingVersion == 0 {
		if hugeVM {
			return fmt.Errorf("Runtime2 requires original complete physical Host domain")
		}
		return nil
	}
	if n.Profile.HostMemoryAccountingVersion != hostguard.HostMemoryAccountingVersion || row == nil {
		return fmt.Errorf("original supported physical Host profile required")
	}
	pools, err := hostguard.PodHugePools(pod)
	if err != nil {
		return err
	}
	allocation := &hostguard.HostMemoryAllocation{ProtocolVersion: 1, Kind: hostguard.HostMemoryNormal, HugePools: pools}
	if !hugeVM {
		row.HostMemory = allocation
		return allocation.Validate()
	}
	budget, err := vm.Spec.DSGARuntimeHostMemoryBudget()
	if err != nil {
		return err
	}
	if !row.Managed || row.VMUID != string(vm.UID) || n.Profile.CPUAccountingVersion != hostguard.CPUAccountingVersion {
		return fmt.Errorf("Runtime2 requires immutable original managed VM and CPU domain")
	}
	found := false
	for _, container := range pod.Spec.Containers {
		if container.Name != "neonvm-runner" {
			continue
		}
		if found {
			return fmt.Errorf("duplicate original Runner container")
		}
		found = true
		request, rExact := container.Resources.Requests.Memory().AsInt64()
		limit, lExact := container.Resources.Limits.Memory().AsInt64()
		hugeRequest, rPresent := container.Resources.Requests[budget.HugeResourceName]
		hugeLimit, lPresent := container.Resources.Limits[budget.HugeResourceName]
		hRequest, hrExact := hugeRequest.AsInt64()
		hLimit, hlExact := hugeLimit.AsInt64()
		if !rExact || !lExact || request <= 0 || request != limit || uint64(limit) != budget.RunnerNormalMemoryBytes || !rPresent || !lPresent || !hrExact || !hlExact || hRequest != hLimit || hLimit <= 0 || uint64(hLimit) != budget.HugeMemoryBytes {
			return fmt.Errorf("actual original Runner normal/huge resources differ from frozen VM profile")
		}
	}
	if !found || len(pools) != 1 || uint64(pools[0].PageSizeBytes) != budget.HugePageSizeBytes || uint64(pools[0].Bytes) != budget.HugeMemoryBytes {
		return fmt.Errorf("complete original Pod must retain the same single full-maximum hstate")
	}
	fullNormal, err := hostguard.PodMemoryLimit(pod)
	if err != nil {
		return err
	}
	requests := kuberesource.PodRequests(pod, kuberesource.PodResourcesOptions{})
	fullRequest, exact := requests.Memory().AsInt64()
	if !exact || fullRequest <= 0 || control.Uint64(fullRequest) != fullNormal || fullNormal < row.HostOverheadBytes || fullNormal != row.PodMemoryLimitBytes {
		return fmt.Errorf("full original Pod normal request/limit does not cover fixed Host normal envelope")
	}
	allocation.Kind = hostguard.HostMemoryHugeFixed
	allocation.FixedNormalBytes = fullNormal
	allocation.MaximumVMBytes = control.Uint64(budget.HugeMemoryBytes)
	row.HostMemory = allocation
	return allocation.Validate()
}

func (s *Service) upgradeHostMemoryAccounting(ctx context.Context, d domain, snapshot *hostguard.Snapshot) (*hostguard.Snapshot, error) {
	state := snapshot.State()
	if d.config.Profile.HostMemoryAccountingVersion == 0 || state.ProtocolVersion == 12 {
		return snapshot, nil
	}
	if d.config.MemoryAccountingUpgradeMode != MemoryAccountingUpgradeSnapshot || state.ProtocolVersion != 11 || state.Profile == nil || state.Placements == nil || d.config.SystemHugePools == nil {
		return nil, fmt.Errorf("physical domain requires explicit complete original v11 upgrade")
	}
	oldProfile := d.config.Profile
	oldProfile.HostMemoryAccountingVersion = 0
	if oldProfile != *state.Profile || state.Binding != d.config.Binding || state.OutsideBytes != d.config.SystemBytes {
		return nil, fmt.Errorf("physical upgrade cannot replace original CPU/memory domain")
	}
	if err := d.config.KubernetesBudget.Inspect(snapshot.Node(), d.config.Profile, d.config.SystemBytes); err != nil {
		return nil, err
	}
	fenced, err := d.store.Fence(ctx, snapshot)
	if err != nil {
		return nil, err
	}
	if err := s.reconcileUpgradePods(ctx, d, fenced); err != nil {
		return nil, err
	}
	state = fenced.State()
	rows := make([]hostguard.Placement, 0, len(*state.Placements))
	for _, old := range *state.Placements {
		pod, err := s.readAllocationPod(ctx, d.config, old.Namespace, old.PodName)
		if err != nil || string(pod.UID) != old.PodUID {
			return nil, fmt.Errorf("physical upgrade original Pod source unavailable")
		}
		canonical, derived, vm, err := s.allocation(ctx, d.config, pod, 0)
		if err != nil {
			return nil, err
		}
		// 升级只增加明示轴；已持有Guest峰值/结清水位继续原样，不按眼前Use降低。
		check, err := memoryUpgradePlacement(old, derived)
		if err != nil {
			return nil, err
		}
		latest, err := s.readAllocationPod(ctx, d.config, old.Namespace, old.PodName)
		if err != nil || latest.UID != canonical.UID || latest.ResourceVersion != canonical.ResourceVersion {
			return nil, fmt.Errorf("original Pod changed across physical upgrade")
		}
		if vm != nil {
			latest, err := s.vm.NeonvmV1().VirtualMachines(vm.Namespace).Get(ctx, vm.Name, metav1.GetOptions{})
			if err != nil || latest.UID != vm.UID || latest.ResourceVersion != vm.ResourceVersion {
				return nil, fmt.Errorf("original VM changed across physical upgrade")
			}
		}
		rows = append(rows, check)
	}
	return d.store.UpgradeMemoryAccounting(ctx, fenced, d.config.Profile, rows, *d.config.SystemHugePools)
}

// 新鲜来源高于原账时先拒绝升级，等原11分配补足或原Owner恢复；不能把
// 眼前未知/越界值覆盖成旧峰值后宣称完整来源。正常更小值仍只保留旧高水位。
func memoryUpgradePlacement(old, derived hostguard.Placement) (hostguard.Placement, error) {
	if derived.MemoryBytes > old.MemoryBytes {
		return hostguard.Placement{}, fmt.Errorf("fresh original Guest capacity exceeds retained pre-upgrade allocation")
	}
	check := old
	check.HostMemory = derived.HostMemory
	derived.MemoryBytes = old.MemoryBytes
	derived.Settled = old.Settled
	derived.Barrier = old.Barrier
	if !reflect.DeepEqual(check, derived) {
		return hostguard.Placement{}, fmt.Errorf("physical upgrade original allocation context changed")
	}
	return check, nil
}
