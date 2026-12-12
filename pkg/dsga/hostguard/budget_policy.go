package hostguard

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"math"
	"reflect"
	"strings"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	core "k8s.io/api/core/v1"
)

const KubernetesBudgetScope = "kubernetes-node-memory-budget-v1"

// KubernetesBudgetPolicy 是可信启动配置中的容量策略，不是整台 Host 内核的物理
// 上界证明。Capacity-Allocatable 已由 Kubernetes 扣除，不能再记入 OutsideBytes。
// SystemReservationBytes 只保留 Allocatable 内尚未扣除的系统预算；所有 Pod/VM
// 仍须以完整硬限额和固定开销入原账本。此策略不替代 Guest 的持续硬约束证据。
type KubernetesBudgetPolicy struct {
	KubeletVersion           string          `json:"kubelet_version,omitempty"`
	ResourceSemantics        string          `json:"resource_semantics,omitempty"`
	HugePools                *[]NodeHugePool `json:"huge_pools,omitempty"`
	CapacityCPUMillicores    control.Uint64  `json:"capacity_cpu_millicores,omitempty"`
	AllocatableCPUMillicores control.Uint64  `json:"allocatable_cpu_millicores,omitempty"`
	ProtocolVersion          uint32          `json:"protocol_version"`
	Scope                    string          `json:"scope"`
	NodeName                 string          `json:"node_name"`
	NodeUID                  string          `json:"node_uid"`
	CapacityBytes            control.Uint64  `json:"capacity_bytes"`
	AllocatableBytes         control.Uint64  `json:"allocatable_bytes"`
	SystemReservationBytes   control.Uint64  `json:"system_reservation_bytes"`
	ProfileSHA256            string          `json:"profile_sha256"`
}

func (p KubernetesBudgetPolicy) Validate() error {
	if err := p.validateMemoryVersion(); err != nil {
		return err
	}
	if p.ProtocolVersion == 1 && (p.CapacityCPUMillicores != 0 || p.AllocatableCPUMillicores != 0) ||
		(p.ProtocolVersion == 2 || p.ProtocolVersion == 3) && (p.CapacityCPUMillicores == 0 || p.AllocatableCPUMillicores == 0 ||
			p.AllocatableCPUMillicores > p.CapacityCPUMillicores) {
		return fmt.Errorf("Kubernetes CPU capacity/version policy differs")
	}
	h, err := hex.DecodeString(p.ProfileSHA256)
	if (p.ProtocolVersion != 1 && p.ProtocolVersion != 2 && p.ProtocolVersion != 3) || p.Scope != KubernetesBudgetScope || control.ValidateID(p.NodeName, "budget Node") != nil || control.ValidateID(p.NodeUID, "budget Node UID") != nil || p.CapacityBytes == 0 || p.AllocatableBytes == 0 || p.AllocatableBytes > p.CapacityBytes || p.SystemReservationBytes == 0 || p.SystemReservationBytes >= p.AllocatableBytes || err != nil || len(h) != sha256.Size || hex.EncodeToString(h) != p.ProfileSHA256 {
		return fmt.Errorf("explicit Kubernetes Node budget requires fixed identity, exact capacity and in-allocatable reservation")
	}
	return nil
}

func (p *KubernetesBudgetPolicy) UnmarshalJSON(raw []byte) error {
	type plain KubernetesBudgetPolicy
	var next plain
	if err := control.UnmarshalObject(raw, &next); err != nil {
		return err
	}
	policy := KubernetesBudgetPolicy(next)
	if err := policy.Validate(); err != nil {
		return err
	}
	*p = policy
	return nil
}

func ProfileSHA256(profile Profile) (string, error) {
	if err := profile.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(profile)
	if err != nil {
		return "", err
	}
	h := sha256.Sum256(raw)
	return hex.EncodeToString(h[:]), nil
}

// ObservedKubernetesBudget derives the policy from the original ledger and Node.
// The Guest's page mode does not determine the Host's accounting version.
func (m Model) ObservedKubernetesBudget(node *core.Node) (KubernetesBudgetPolicy, error) {
	var zero KubernetesBudgetPolicy
	if node == nil || m.Profile == nil || m.Binding.NodeUID != node.UID || m.Binding.NodeName != node.Name {
		return zero, fmt.Errorf("original budget Node and ledger profile required")
	}
	digest, err := ProfileSHA256(*m.Profile)
	if err != nil {
		return zero, err
	}
	capacity, capExact := node.Status.Capacity.Memory().AsInt64()
	allocatable, allocExact := node.Status.Allocatable.Memory().AsInt64()
	if !capExact || !allocExact || capacity <= 0 || allocatable <= 0 {
		return zero, fmt.Errorf("exact Host memory capacity and allocatable required")
	}
	policy := KubernetesBudgetPolicy{
		ProtocolVersion: 1, Scope: KubernetesBudgetScope, NodeName: node.Name, NodeUID: string(node.UID),
		CapacityBytes: control.Uint64(capacity), AllocatableBytes: control.Uint64(allocatable),
		SystemReservationBytes: m.OutsideBytes, ProfileSHA256: digest,
	}
	if m.Profile.CPUAccountingVersion == CPUAccountingVersion {
		policy.ProtocolVersion = 2
		policy.CapacityCPUMillicores, policy.AllocatableCPUMillicores, err = nodeCPUCapacity(node)
		if err != nil {
			return zero, err
		}
	}
	if m.Profile.HostMemoryAccountingVersion == HostMemoryAccountingVersion {
		pools, err := NodeHugePools(node)
		if err != nil {
			return zero, err
		}
		policy.ProtocolVersion = 3
		policy.KubeletVersion = node.Status.NodeInfo.KubeletVersion
		policy.ResourceSemantics = KubernetesPhysicalResourceSemantics
		policy.HugePools = &pools
	}
	if err := policy.Inspect(node, *m.Profile, m.OutsideBytes); err != nil {
		return zero, err
	}
	return policy, nil
}

// Inspect 使用真实 Node 读取值；任何 UID、容量或原配置漂移均拒绝新资格/授予。
// 返回成功只说明预算合同一致，不认证宿主机未计费内核开销的绝对上界。
func (p KubernetesBudgetPolicy) Inspect(node *core.Node, profile Profile, outside control.Uint64) error {
	if err := p.Validate(); err != nil {
		return err
	}
	digest, err := ProfileSHA256(profile)
	if err != nil || digest != p.ProfileSHA256 || outside != p.SystemReservationBytes || node == nil || node.Name != p.NodeName || string(node.UID) != p.NodeUID || node.ResourceVersion == "" || node.DeletionTimestamp != nil {
		return fmt.Errorf("original Kubernetes budget identity/profile/reservation changed")
	}
	if profile.CPUAccountingVersion == CPUAccountingVersion {
		if p.ProtocolVersion != 2 && p.ProtocolVersion != 3 {
			return fmt.Errorf("fixed CPU accounting requires Kubernetes budget policy v2")
		}
		capacityCPU, allocatableCPU, err := nodeCPUCapacity(node)
		if err != nil || capacityCPU != p.CapacityCPUMillicores || allocatableCPU != p.AllocatableCPUMillicores ||
			profile.SystemCPUMillicores >= allocatableCPU {
			return fmt.Errorf("original Kubernetes CPU capacity/allocatable/system commitment changed")
		}
	} else if p.ProtocolVersion != 1 {
		return fmt.Errorf("historical profile cannot acquire a CPU policy")
	}
	if profile.HostMemoryAccountingVersion == HostMemoryAccountingVersion {
		if p.ProtocolVersion != 3 || p.KubeletVersion != node.Status.NodeInfo.KubeletVersion {
			return fmt.Errorf("original kubelet physical resource semantics/version changed")
		}
		pools, err := NodeHugePools(node)
		if err != nil || !reflect.DeepEqual(pools, *p.HugePools) {
			return fmt.Errorf("complete original Node hstate capacity/allocatable changed")
		}
	} else if p.ProtocolVersion == 3 {
		return fmt.Errorf("historical memory profile cannot acquire physical memory policy")
	}
	capacity, exactCapacity := node.Status.Capacity.Memory().AsInt64()
	allocatable, exactAllocatable := node.Status.Allocatable.Memory().AsInt64()
	if !exactCapacity || !exactAllocatable || capacity <= 0 || allocatable <= 0 || control.Uint64(capacity) != p.CapacityBytes || control.Uint64(allocatable) != p.AllocatableBytes {
		return fmt.Errorf("original Kubernetes budget capacity/allocatable changed")
	}
	return nil
}

const KubernetesPhysicalResourceSemantics = "kubernetes-v1.36.6-container-resource-intersection-v1"

// 首个资源面按已审上游1.36.6语义，发行后缀仍逐字冻结；不是把typed SDK
// 版本当现场版本。未来Kubelet行为变化必须提供新资格，不能用>=接受。
func (p KubernetesBudgetPolicy) validateMemoryVersion() error {
	if p.ProtocolVersion != 3 {
		if p.KubeletVersion != "" || p.ResourceSemantics != "" || p.HugePools != nil {
			return fmt.Errorf("historical Kubernetes policy cannot acquire physical memory fields")
		}
		return nil
	}
	base, _, _ := strings.Cut(p.KubeletVersion, "+")
	if base != "v1.36.6" || strings.ContainsAny(p.KubeletVersion, " \t\r\n") || p.ResourceSemantics != KubernetesPhysicalResourceSemantics || p.HugePools == nil || *p.HugePools == nil || len(*p.HugePools) > MaxHugePools {
		return fmt.Errorf("explicit supported kubelet version/resource semantics/all hstates required")
	}
	var previous control.Uint64
	for _, pool := range *p.HugePools {
		if _, err := HugeResourceName(pool.PageSizeBytes); err != nil {
			return err
		}
		if pool.PageSizeBytes <= previous || pool.CapacityBytes > control.Uint64(math.MaxInt64) || pool.AllocatableBytes > pool.CapacityBytes || pool.CapacityBytes%pool.PageSizeBytes != 0 || pool.AllocatableBytes%pool.PageSizeBytes != 0 {
			return fmt.Errorf("complete canonical Kubernetes hstate policy required")
		}
		previous = pool.PageSizeBytes
	}
	return nil
}
