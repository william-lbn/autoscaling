package v1

import (
	"fmt"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"math"
	"strings"
)

// Runtime2继承CPU1，只新建可选择Host普通页/独立大页池计费的冻结合同。
const RuntimeContractHostHuge uint32 = 2

// DSGAHostMemoryBacking只声明冻结几何/普通内存硬限，不自证实际Host hstate、
// QEMU FD/VMA或memcg没有双重计费。真实供给/映射/退出由原Runner与Node来源证明。
type DSGAHostMemoryBacking struct {
	// +kubebuilder:validation:Minimum=1
	// +kubebuilder:validation:Maximum=1
	ProtocolVersion uint32 `json:"protocolVersion"`
	// +kubebuilder:validation:Minimum=1
	PageSizeBytes uint64 `json:"pageSizeBytes"`
	// 整个Runner/QEMU/控制/I/O/页表普通内存包络；不包含hugetlb VM backing。
	// +kubebuilder:validation:Minimum=1
	RunnerNormalMemoryBytes uint64 `json:"runnerNormalMemoryBytes"`
}

type DSGAHostMemoryBudget struct {
	RunnerNormalMemoryBytes uint64
	HugePageSizeBytes       uint64
	HugeMemoryBytes         uint64
	HugeResourceName        core.ResourceName
}

// RuntimeHasFixedCPU只接受已知显式版本，未知未来版不能用>=假装兼容。
func RuntimeHasFixedCPU(version uint32) bool {
	return version == RuntimeContractFixedCPU || version == RuntimeContractHostHuge
}

func HostHugeResourceName(pageSizeBytes uint64) (core.ResourceName, error) {
	if pageSizeBytes == 0 || pageSizeBytes > math.MaxInt64 || pageSizeBytes&(pageSizeBytes-1) != 0 {
		return "", fmt.Errorf("Host huge page size is not an exact supported integer geometry")
	}
	return core.ResourceName("hugepages-" + resource.NewQuantity(int64(pageSizeBytes), resource.BinarySI).String()), nil
}

func exactHostMemory(q resource.Quantity) (uint64, error) {
	value, exact := q.AsInt64()
	if !exact || value <= 0 {
		return 0, fmt.Errorf("Host memory quantity is not exact positive bytes")
	}
	return uint64(value), nil
}

// DSGARuntimeHostMemoryBudget不将Guest目标反投影成Host普通内存。完整最大VM包
// 在hstate独立持有；普通内存和huge请求各自req==limit，返回值尚非平台资格。
func (s *VirtualMachineSpec) DSGARuntimeHostMemoryBudget() (DSGAHostMemoryBudget, error) {
	var none DSGAHostMemoryBudget
	if s == nil || s.DSGABootstrap == nil || s.DSGABootstrap.RuntimeContractVersion != RuntimeContractHostHuge {
		return none, fmt.Errorf("explicit Host huge backing Runtime2 is not selected")
	}
	backing := s.DSGABootstrap.HostMemoryBacking
	if backing == nil || backing.ProtocolVersion != 1 || backing.RunnerNormalMemoryBytes == 0 || backing.RunnerNormalMemoryBytes > math.MaxInt64 {
		return none, fmt.Errorf("original Host backing normal-memory contract is incomplete")
	}
	hugeName, err := HostHugeResourceName(backing.PageSizeBytes)
	if err != nil {
		return none, err
	}
	slot, exact := s.Guest.MemorySlotSize.AsInt64()
	slots := s.Guest.MemorySlots
	if !exact || slot <= 0 || slots.Min <= 0 || slots.Max < slots.Min || slots.Use < slots.Min || slots.Use > slots.Max ||
		uint64(slots.Max) > math.MaxInt64/uint64(slot) {
		return none, fmt.Errorf("original Guest maximum memory geometry is not exact")
	}
	maximum := uint64(slots.Max) * uint64(slot)
	if maximum%backing.PageSizeBytes != 0 || uint64(slots.Min)*uint64(slot)%backing.PageSizeBytes != 0 {
		return none, fmt.Errorf("original Guest memory envelope is not aligned to its Host hstate")
	}
	normalRequest, e1 := exactHostMemory(s.PodResources.Requests[core.ResourceMemory])
	normalLimit, e2 := exactHostMemory(s.PodResources.Limits[core.ResourceMemory])
	hugeRequest, e3 := exactHostMemory(s.PodResources.Requests[hugeName])
	hugeLimit, e4 := exactHostMemory(s.PodResources.Limits[hugeName])
	if e1 != nil || e2 != nil || e3 != nil || e4 != nil || normalRequest != backing.RunnerNormalMemoryBytes || normalLimit != normalRequest ||
		hugeRequest != maximum || hugeLimit != hugeRequest {
		return none, fmt.Errorf("Host normal and independent huge Pod budgets do not equal their frozen complete envelopes")
	}
	for _, list := range []core.ResourceList{s.PodResources.Requests, s.PodResources.Limits} {
		for name, value := range list {
			if strings.HasPrefix(string(name), "hugepages-") && name != hugeName && value.Sign() != 0 {
				return none, fmt.Errorf("unexpected additional Host hstate is outside this fixed backing contract")
			}
		}
	}
	return DSGAHostMemoryBudget{RunnerNormalMemoryBytes: normalRequest, HugePageSizeBytes: backing.PageSizeBytes,
		HugeMemoryBytes: maximum, HugeResourceName: hugeName}, nil
}
