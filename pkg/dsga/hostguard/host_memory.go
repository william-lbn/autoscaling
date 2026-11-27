package hostguard

import (
	"context"
	"fmt"
	"math"
	"reflect"
	"slices"
	"strings"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	kuberesource "k8s.io/kubernetes/pkg/api/v1/resource"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

const HostMemoryAccountingVersion uint32 = 1
const HostMemoryNormal = "normal"
const HostMemoryHugeFixed = "hugetlb-fixed"
const MaxHugePools = 16

// HugePoolBytes每个hstate独立保留，Bytes为物理字节而不是页数。规范顺序防止
// 同页型别名/重复条目产生第二种预算表示；零池用显式[]，不把缺失当零。
type HugePoolBytes struct {
	PageSizeBytes control.Uint64 `json:"page_size_bytes"`
	Bytes         control.Uint64 `json:"bytes"`
}

func HugeResourceName(page control.Uint64) (core.ResourceName, error) {
	if page < 4096 || page > control.Uint64(math.MaxInt64) || page&(page-1) != 0 {
		return "", fmt.Errorf("unsupported exact huge page size")
	}
	return core.ResourceName("hugepages-" + resource.NewQuantity(int64(page), resource.BinarySI).String()), nil
}
func validateHugePools(pools []HugePoolBytes, zero bool) error {
	if pools == nil || len(pools) > MaxHugePools {
		return fmt.Errorf("explicit bounded complete hstate vector required")
	}
	var previous control.Uint64
	for _, pool := range pools {
		if _, err := HugeResourceName(pool.PageSizeBytes); err != nil {
			return err
		}
		if pool.PageSizeBytes <= previous || pool.Bytes > control.Uint64(math.MaxInt64) || pool.Bytes%pool.PageSizeBytes != 0 || !zero && pool.Bytes == 0 {
			return fmt.Errorf("hstate vector duplicate, unsorted, inexact or empty reservation")
		}
		previous = pool.PageSizeBytes
	}
	return nil
}

// HostMemoryAllocation保存Host资源向量；MemoryBytes仍是原Guest容量。fixed
// 模式按完整Guest最大值持有大页，VM缩小或PG归池不改变这两个固定轴。
type HostMemoryAllocation struct {
	ProtocolVersion  uint32          `json:"protocol_version"`
	Kind             string          `json:"kind"`
	FixedNormalBytes control.Uint64  `json:"fixed_normal_bytes,omitempty"`
	MaximumVMBytes   control.Uint64  `json:"maximum_vm_bytes,omitempty"`
	HugePools        []HugePoolBytes `json:"huge_pools"`
}

func (a HostMemoryAllocation) Validate() error {
	if a.ProtocolVersion != 1 {
		return fmt.Errorf("unsupported Host memory allocation version")
	}
	if err := validateHugePools(a.HugePools, false); err != nil {
		return err
	}
	switch a.Kind {
	case HostMemoryNormal:
		if a.FixedNormalBytes != 0 || a.MaximumVMBytes != 0 {
			return fmt.Errorf("normal Host allocation cannot project a fixed Guest huge envelope")
		}
	case HostMemoryHugeFixed:
		if a.FixedNormalBytes == 0 || a.FixedNormalBytes > control.Uint64(math.MaxInt64) || a.MaximumVMBytes == 0 || len(a.HugePools) != 1 || a.HugePools[0].Bytes != a.MaximumVMBytes || a.FixedNormalBytes > control.Uint64(math.MaxInt64)-a.MaximumVMBytes {
			return fmt.Errorf("complete independent normal and full-maximum huge allocation required")
		}
	default:
		return fmt.Errorf("unsupported Host memory backing kind")
	}
	return nil
}
func (a *HostMemoryAllocation) UnmarshalJSON(raw []byte) error {
	type plain HostMemoryAllocation
	var v plain
	if err := control.UnmarshalObject(raw, &v); err != nil {
		return err
	}
	*a = HostMemoryAllocation(v)
	return a.Validate()
}
func cloneHostMemory(a *HostMemoryAllocation) *HostMemoryAllocation {
	if a == nil {
		return nil
	}
	copy := *a
	copy.HugePools = slices.Clone(a.HugePools)
	return &copy
}
func (p Placement) memoryNormalBytes() (control.Uint64, error) {
	legacy := max(p.MemoryBytes+p.HostOverheadBytes, p.PodMemoryLimitBytes)
	if p.HostMemory == nil {
		return legacy, nil
	}
	if err := p.HostMemory.Validate(); err != nil {
		return 0, err
	}
	if p.HostMemory.Kind == HostMemoryNormal {
		return legacy, nil
	}
	if !p.Managed || p.MemoryBytes > p.HostMemory.MaximumVMBytes || p.HostMemory.FixedNormalBytes < p.HostOverheadBytes || p.PodMemoryLimitBytes != p.HostMemory.FixedNormalBytes {
		return 0, fmt.Errorf("fixed huge Host allocation changed original Guest/normal envelope")
	}
	return p.HostMemory.FixedNormalBytes, nil
}
func (p Plan) memoryAxesZero() bool {
	return p.HostMemoryAccountingVersion == 0 && p.HostNormalReservedMemoryBytes == 0 && p.HostHugePageSizeBytes == 0 && p.HostHugeReservedMemoryBytes == 0
}
func (p Plan) memoryNormalBytes(legacy control.Uint64) (control.Uint64, error) {
	if p.memoryAxesZero() {
		return legacy, nil
	}
	if p.HostMemoryAccountingVersion != HostMemoryAccountingVersion || p.HostNormalReservedMemoryBytes == 0 || p.HostNormalReservedMemoryBytes < p.HostOverheadBytes || p.HostNormalReservedMemoryBytes != p.PodMemoryLimitBytes || p.HostHugeReservedMemoryBytes < max(p.BeforeBytes, p.Request.TargetVMMemoryBytes) {
		return 0, fmt.Errorf("complete Host plan normal/full huge envelope required")
	}
	if err := validateHugePools([]HugePoolBytes{{p.HostHugePageSizeBytes, p.HostHugeReservedMemoryBytes}}, false); err != nil {
		return 0, err
	}
	if p.HostNormalReservedMemoryBytes > control.Uint64(math.MaxInt64)-p.HostHugeReservedMemoryBytes {
		return 0, fmt.Errorf("Host physical plan overflows")
	}
	return p.HostNormalReservedMemoryBytes, nil
}

// PhysicalBytes只用于物理来源总额；Node普通memory预算必须继续使用Bytes。
func (p Plan) PhysicalBytes() (control.Uint64, error) {
	normal, err := p.Bytes()
	if err != nil {
		return 0, err
	}
	return normal + p.HostHugeReservedMemoryBytes, nil
}
func (p Plan) withHostMemory(row Placement) Plan {
	if row.HostMemory != nil && row.HostMemory.Kind == HostMemoryHugeFixed {
		p.HostMemoryAccountingVersion = HostMemoryAccountingVersion
		p.HostNormalReservedMemoryBytes = row.HostMemory.FixedNormalBytes
		p.HostHugePageSizeBytes = row.HostMemory.HugePools[0].PageSizeBytes
		p.HostHugeReservedMemoryBytes = row.HostMemory.HugePools[0].Bytes
	}
	return p
}
func (p Plan) clearHostMemory() Plan {
	p.HostMemoryAccountingVersion = 0
	p.HostNormalReservedMemoryBytes = 0
	p.HostHugePageSizeBytes = 0
	p.HostHugeReservedMemoryBytes = 0
	return p
}
func (p Plan) matchesHostMemory(row Placement) bool {
	return reflect.DeepEqual(p, p.clearHostMemory().withHostMemory(row))
}

func (p Profile) validateHostMemory() error {
	if p.HostMemoryAccountingVersion == 0 {
		return nil
	}
	if p.HostMemoryAccountingVersion != HostMemoryAccountingVersion || p.CPUAccountingVersion != CPUAccountingVersion {
		return fmt.Errorf("explicit Host memory accounting requires known CPU and memory versions")
	}
	return nil
}
func (m Model) validateHostMemoryAccounting() error {
	enabled := m.Profile != nil && m.Profile.HostMemoryAccountingVersion == HostMemoryAccountingVersion
	if enabled && m.ProtocolVersion != 12 || m.ProtocolVersion == 12 && !enabled {
		return fmt.Errorf("Host physical memory accounting requires explicit model v12")
	}
	if !enabled {
		if m.SystemHugePools != nil {
			return fmt.Errorf("historical model cannot acquire hstate accounting")
		}
		if m.Placements != nil {
			for _, row := range *m.Placements {
				if row.HostMemory != nil {
					return fmt.Errorf("historical placement cannot acquire physical memory fields")
				}
			}
		}
		for _, h := range m.Holds {
			if !h.Plan.memoryAxesZero() {
				return fmt.Errorf("historical hold cannot acquire physical memory fields")
			}
		}
		return nil
	}
	if m.SystemHugePools == nil {
		return fmt.Errorf("explicit in-allocatable system hstate reservations required")
	}
	if err := validateHugePools(*m.SystemHugePools, true); err != nil {
		return err
	}
	if m.Placements == nil {
		return fmt.Errorf("complete original placement vector required")
	}
	for _, row := range *m.Placements {
		if row.HostMemory == nil || row.HostMemory.Validate() != nil {
			return fmt.Errorf("original placement is missing its explicit Host memory vector")
		}
	}
	for _, h := range m.Holds {
		row, err := m.Placement(h.Plan.RunnerPodUID)
		if err != nil || !h.Plan.matchesHostMemory(row) {
			return fmt.Errorf("Host hold differs from original fixed normal/huge allocation")
		}
	}
	_, err := m.UsedHugePools()
	return err
}
func (m Model) UsedHugePools() ([]HugePoolBytes, error) {
	if m.Profile == nil || m.Profile.HostMemoryAccountingVersion == 0 {
		return nil, nil
	}
	if m.Profile.HostMemoryAccountingVersion != HostMemoryAccountingVersion || m.SystemHugePools == nil || m.Placements == nil {
		return nil, fmt.Errorf("complete original hstate ledger required")
	}
	sums := map[control.Uint64]control.Uint64{}
	add := func(pools []HugePoolBytes) error {
		for _, p := range pools {
			if p.Bytes > control.Uint64(math.MaxInt64)-sums[p.PageSizeBytes] {
				return fmt.Errorf("Host hstate reservations overflow")
			}
			sums[p.PageSizeBytes] += p.Bytes
		}
		return nil
	}
	if err := validateHugePools(*m.SystemHugePools, true); err != nil {
		return nil, err
	}
	if err := add(*m.SystemHugePools); err != nil {
		return nil, err
	}
	for _, row := range *m.Placements {
		if row.HostMemory == nil || row.HostMemory.Validate() != nil {
			return nil, fmt.Errorf("original placement hstate reservation unknown")
		}
		if err := add(row.HostMemory.HugePools); err != nil {
			return nil, err
		}
	}
	result := make([]HugePoolBytes, 0, len(sums))
	for page, bytes := range sums {
		result = append(result, HugePoolBytes{page, bytes})
	}
	slices.SortFunc(result, func(a, b HugePoolBytes) int {
		if a.PageSizeBytes < b.PageSizeBytes {
			return -1
		}
		if a.PageSizeBytes > b.PageSizeBytes {
			return 1
		}
		return 0
	})
	return result, nil
}

type NodeHugePool struct {
	PageSizeBytes    control.Uint64 `json:"page_size_bytes"`
	CapacityBytes    control.Uint64 `json:"capacity_bytes"`
	AllocatableBytes control.Uint64 `json:"allocatable_bytes"`
}

// NodeHugePools同时核每个hstate。Kubelet已在normal Allocatable扣全部池，
// 本函数只检查另一资源轴；不得将所选池再从normal减掉。
func NodeHugePools(node *core.Node) ([]NodeHugePool, error) {
	if node == nil || node.UID == "" || node.ResourceVersion == "" || node.DeletionTimestamp != nil {
		return nil, fmt.Errorf("original complete Node hstate source required")
	}
	names := map[core.ResourceName]bool{}
	for _, resources := range []core.ResourceList{node.Status.Capacity, node.Status.Allocatable} {
		for name := range resources {
			if strings.HasPrefix(string(name), "hugepages-") {
				names[name] = true
			}
		}
	}
	if len(names) > MaxHugePools {
		return nil, fmt.Errorf("Node hstate bound exceeded")
	}
	result := make([]NodeHugePool, 0, len(names))
	for name := range names {
		page, err := resource.ParseQuantity(strings.TrimPrefix(string(name), "hugepages-"))
		if err != nil {
			return nil, err
		}
		bytes, exact := page.AsInt64()
		if !exact || bytes <= 0 {
			return nil, fmt.Errorf("non-exact Node hstate name")
		}
		canonical, err := HugeResourceName(control.Uint64(bytes))
		if err != nil || canonical != name {
			return nil, fmt.Errorf("non-canonical or duplicate hstate resource name")
		}
		cap, hasCap := node.Status.Capacity[name]
		available, hasAvailable := node.Status.Allocatable[name]
		c, cExact := cap.AsInt64()
		a, aExact := available.AsInt64()
		if !hasCap || !hasAvailable || !cExact || !aExact || c < 0 || a < 0 || a > c || c%bytes != 0 || a%bytes != 0 {
			return nil, fmt.Errorf("Node hstate capacity/allocatable absent, inexact or inconsistent")
		}
		result = append(result, NodeHugePool{control.Uint64(bytes), control.Uint64(c), control.Uint64(a)})
	}
	slices.SortFunc(result, func(a, b NodeHugePool) int {
		if a.PageSizeBytes < b.PageSizeBytes {
			return -1
		}
		if a.PageSizeBytes > b.PageSizeBytes {
			return 1
		}
		return 0
	})
	return result, nil
}

// CheckResourceCapacity在同一原Node RV核三轴；它只用于授予/资格读取，
// 不放进通用write，避免容量漂移后连封存/真实退役都不能持久化。
func (m Model) CheckResourceCapacity(node *core.Node) error {
	if err := m.CheckCPUCapacity(node); err != nil {
		return err
	}
	used, err := m.UsedBytes()
	if err != nil {
		return err
	}
	available, err := capacity(node)
	if err != nil || used > available {
		return fmt.Errorf("complete original normal memory commitment exceeds Node allocatable")
	}
	if m.Profile == nil || m.Profile.HostMemoryAccountingVersion == 0 {
		return nil
	}
	if m.Profile.HostMemoryAccountingVersion != HostMemoryAccountingVersion || node.UID != m.Binding.NodeUID || node.Name != m.Binding.NodeName {
		return fmt.Errorf("original Host memory domain changed")
	}
	pools, err := NodeHugePools(node)
	if err != nil {
		return err
	}
	usage, err := m.UsedHugePools()
	if err != nil {
		return err
	}
	for _, held := range usage {
		found := false
		for _, pool := range pools {
			if pool.PageSizeBytes == held.PageSizeBytes {
				found = true
				if held.Bytes > pool.AllocatableBytes {
					return fmt.Errorf("complete original hugepage hstate commitment exceeds Node allocatable")
				}
			}
		}
		if !found {
			return fmt.Errorf("retained original hstate disappeared from Node allocatable")
		}
	}
	return nil
}

func PodHugePools(pod *core.Pod) ([]HugePoolBytes, error) {
	if pod == nil || len(pod.Spec.Containers) == 0 || len(pod.Spec.EphemeralContainers) != 0 {
		return nil, fmt.Errorf("complete original Pod hstate source required")
	}
	for _, containers := range [][]core.Container{pod.Spec.Containers, pod.Spec.InitContainers} {
		for _, c := range containers {
			names := map[core.ResourceName]bool{}
			for _, resources := range []core.ResourceList{c.Resources.Requests, c.Resources.Limits} {
				for name := range resources {
					if strings.HasPrefix(string(name), "hugepages-") {
						names[name] = true
					}
				}
			}
			for name := range names {
				request, rOK := c.Resources.Requests[name]
				limit, lOK := c.Resources.Limits[name]
				if !rOK || !lOK || request.Cmp(limit) != 0 {
					return nil, fmt.Errorf("Pod hstate requests and limits must describe the same complete hard commitment")
				}
			}
		}
	}
	requests := kuberesource.PodRequests(pod, kuberesource.PodResourcesOptions{})
	limits := kuberesource.PodLimits(pod, kuberesource.PodResourcesOptions{})
	result := []HugePoolBytes{}
	for name, q := range limits {
		if !strings.HasPrefix(string(name), "hugepages-") {
			continue
		}
		request, ok := requests[name]
		if !ok || request.Cmp(q) != 0 {
			return nil, fmt.Errorf("complete effective Pod hstate request/limit differ")
		}
		page, err := resource.ParseQuantity(strings.TrimPrefix(string(name), "hugepages-"))
		if err != nil {
			return nil, err
		}
		p, exact := page.AsInt64()
		if !exact || p <= 0 {
			return nil, fmt.Errorf("Pod hstate name is inexact")
		}
		canonical, err := HugeResourceName(control.Uint64(p))
		if err != nil || canonical != name {
			return nil, fmt.Errorf("Pod hstate resource name is not canonical")
		}
		bytes, exact := q.AsInt64()
		if !exact || bytes < 0 || bytes%p != 0 {
			return nil, fmt.Errorf("Pod hstate bytes are inexact or overflow")
		}
		if bytes != 0 {
			result = append(result, HugePoolBytes{control.Uint64(p), control.Uint64(bytes)})
		}
	}
	slices.SortFunc(result, func(a, b HugePoolBytes) int {
		if a.PageSizeBytes < b.PageSizeBytes {
			return -1
		}
		if a.PageSizeBytes > b.PageSizeBytes {
			return 1
		}
		return 0
	})
	return result, validateHugePools(result, false)
}
func validatePlacementPodMemory(row Placement, pod *core.Pod) error {
	if row.HostMemory == nil {
		return fmt.Errorf("explicit original Host memory allocation required")
	}
	actual, err := PodHugePools(pod)
	if err != nil {
		return err
	}
	if !reflect.DeepEqual(actual, row.HostMemory.HugePools) {
		return fmt.Errorf("original Pod full hstate reservation differs from frozen Host vector")
	}
	if row.HostMemory.Kind == HostMemoryHugeFixed {
		limits, err := PodMemoryLimit(pod)
		if err != nil || limits != row.HostMemory.FixedNormalBytes {
			return fmt.Errorf("original full Pod normal hardlimit differs from fixed Host normal commitment")
		}
		requests := kuberesource.PodRequests(pod, kuberesource.PodResourcesOptions{})
		normal, exact := requests.Memory().AsInt64()
		if !exact || normal <= 0 || control.Uint64(normal) != limits {
			return fmt.Errorf("fixed huge profile requires full Pod normal request=limit")
		}
	}
	return nil
}

// 仅新明确v12调用raw API核同UID/RV；旧域保持原SDK冻结语义。
func (s *Store) placementPod(ctx context.Context, m Model, namespace, name string) (*core.Pod, error) {
	if m.ProtocolVersion == 12 {
		return ReadResourceVerifiedPod(ctx, s.core, namespace, name)
	}
	return s.core.Pods(namespace).Get(ctx, name, metav1.GetOptions{})
}
