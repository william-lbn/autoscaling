package hostguard

import (
	"context"
	"encoding/json"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"math"
	"strings"
	"testing"
)

func hostMemoryProfile() Profile {
	p := cpuAccountingProfile()
	p.HostMemoryAccountingVersion = HostMemoryAccountingVersion
	return p
}

func TestUnpublishedRetirementMatchesPersistedHostAllocation(t *testing.T) {
	for _, huge := range []bool{false, true} {
		_, original := hostMemoryPod("retiring", huge)
		raw, err := json.Marshal(original)
		require.NoError(t, err)
		var restored Placement
		require.NoError(t, json.Unmarshal(raw, &restored))
		require.NotSame(t, original.HostMemory, restored.HostMemory)
		require.True(t, original.sameUnpublishedAllocation(restored))
		if huge {
			restored.HostMemory.HugePools[0].Bytes -= restored.HostMemory.HugePools[0].PageSizeBytes
			require.False(t, original.sameUnpublishedAllocation(restored))
			restored.HostMemory.HugePools[0].Bytes += restored.HostMemory.HugePools[0].PageSizeBytes
		}
		restored.MemoryBytes++
		require.False(t, original.sameUnpublishedAllocation(restored))
	}
}
func setMemoryNode(f *nodeAPI) {
	setCPUNodeCapacity(f, "8")
	f.mu.Lock()
	defer f.mu.Unlock()
	f.node.Status.NodeInfo.KubeletVersion = "v1.36.6+rke2r1"
	f.node.Status.Capacity[core.ResourceMemory] = resource.MustParse("24Gi")
	f.node.Status.Allocatable[core.ResourceMemory] = resource.MustParse("8Gi")
	f.node.Status.Capacity["hugepages-2Mi"] = resource.MustParse("16Gi")
	f.node.Status.Allocatable["hugepages-2Mi"] = resource.MustParse("16Gi")
	f.node.Status.Capacity["hugepages-1Gi"] = resource.MustParse("0")
	f.node.Status.Allocatable["hugepages-1Gi"] = resource.MustParse("0")
}
func hostMemoryPod(name string, huge bool) (core.Pod, Placement) {
	pod, row := cpuPodAndPlacement(name, 1000)
	pod.TypeMeta = metav1.TypeMeta{APIVersion: "v1", Kind: "Pod"}
	row.HostMemory = &HostMemoryAllocation{ProtocolVersion: 1, Kind: HostMemoryNormal, HugePools: []HugePoolBytes{}}
	if huge {
		row.Managed = true
		row.VMName = "vm-" + name
		row.VMUID = "vm-uid-" + name
		row.Incarnation = strings.Repeat("a", 32)
		row.MemoryBytes = 4 << 30
		row.PodMemoryLimitBytes = 512 << 20
		row.HostOverheadBytes = allocationProfile().VMOverheadBytes
		row.HostMemory = &HostMemoryAllocation{ProtocolVersion: 1, Kind: HostMemoryHugeFixed, FixedNormalBytes: 512 << 20, MaximumVMBytes: 8 << 30, HugePools: []HugePoolBytes{{2 << 20, 8 << 30}}}
		yes := true
		pod.OwnerReferences = []metav1.OwnerReference{{APIVersion: "vm.neon.tech/v1", Kind: "VirtualMachine", Name: row.VMName, UID: types.UID(row.VMUID), Controller: &yes}}
		pod.Spec.Containers[0].Resources.Requests[core.ResourceMemory] = resource.MustParse("512Mi")
		pod.Spec.Containers[0].Resources.Requests["hugepages-2Mi"] = resource.MustParse("8Gi")
		pod.Spec.Containers[0].Resources.Limits["hugepages-2Mi"] = resource.MustParse("8Gi")
	}
	return pod, row
}

func TestHostMemoryOriginalNodeCASSeparatesNormalHugeAndCPU(t *testing.T) {
	f, store := newNodeAPI(t)
	setMemoryNode(f)
	ctx := context.Background()
	snapshot, err := store.InitializeMemoryAllocations(ctx, "node-rv-1", 1<<30, hostMemoryProfile(), []Placement{}, []HugePoolBytes{})
	require.NoError(t, err)
	require.EqualValues(t, 12, snapshot.State().ProtocolVersion)
	one, a := hostMemoryPod("one", true)
	two, b := hostMemoryPod("two", true)
	three, c := hostMemoryPod("three", true)
	f.mu.Lock()
	f.pods["testing/one"], f.pods["testing/two"], f.pods["testing/three"] = one, two, three
	f.loseReply = true
	f.mu.Unlock()
	_, _, err = store.HoldPlacement(ctx, snapshot, a)
	var unknown *UnconfirmedWrite
	require.ErrorAs(t, err, &unknown)
	recovered := f.store(t, "another-scheduler")
	snapshot, err = recovered.Load(ctx)
	require.NoError(t, err)
	version := snapshot.ResourceVersion()
	snapshot, held, err := recovered.HoldPlacement(ctx, snapshot, a)
	require.NoError(t, err)
	require.Equal(t, a, held)
	require.Equal(t, version, snapshot.ResourceVersion())
	snapshot, _, err = recovered.HoldPlacement(ctx, snapshot, b)
	require.NoError(t, err)
	normal, err := snapshot.State().UsedBytes()
	require.NoError(t, err)
	require.EqualValues(t, 2<<30, normal, "normal allocatable已经扣整池，不能把Guest huge再计normal")
	huge, err := snapshot.State().UsedHugePools()
	require.NoError(t, err)
	require.Equal(t, []HugePoolBytes{{2 << 20, 16 << 30}}, huge)
	_, _, err = recovered.HoldPlacement(ctx, snapshot, c)
	require.ErrorContains(t, err, "hugepage")
	now, err := store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, snapshot.State(), now.State())
	a.HostMemory.HugePools[0].Bytes = 2 << 30
	row, err := snapshot.State().Placement(a.PodUID)
	require.NoError(t, err)
	require.EqualValues(t, 8<<30, row.HostMemory.HugePools[0].Bytes, "输入与所有读取副本不能共享pool slice")
}

func TestHostMemoryAllHstatesAndCanonicalCapacity(t *testing.T) {
	for _, mode := range []string{"valid", "unselected-state-missing-allocatable", "alias", "unaligned", "allocatable-exceeds-capacity", "capacity-overflow"} {
		t.Run(mode, func(t *testing.T) {
			f, _ := newNodeAPI(t)
			setMemoryNode(f)
			node := f.node.DeepCopy()
			switch mode {
			case "unselected-state-missing-allocatable":
				delete(node.Status.Allocatable, "hugepages-1Gi")
			case "alias":
				node.Status.Capacity["hugepages-2048Ki"] = resource.MustParse("2Gi")
				node.Status.Allocatable["hugepages-2048Ki"] = resource.MustParse("2Gi")
			case "unaligned":
				node.Status.Allocatable["hugepages-2Mi"] = resource.MustParse("1")
			case "allocatable-exceeds-capacity":
				node.Status.Allocatable["hugepages-2Mi"] = resource.MustParse("18Gi")
			case "capacity-overflow":
				node.Status.Capacity["hugepages-2Mi"] = resource.MustParse("9223372036854775808")
			}
			pools, err := NodeHugePools(node)
			if mode == "valid" {
				require.NoError(t, err)
				require.Len(t, pools, 2)
				require.EqualValues(t, 2<<20, pools[0].PageSizeBytes)
			} else {
				require.Error(t, err)
			}
		})
	}
}

func TestHostMemoryFreezeRejectsGuestProjectionAndUnknownFields(t *testing.T) {
	_, row := hostMemoryPod("one", true)
	normal, err := row.Bytes()
	require.NoError(t, err)
	require.EqualValues(t, 512<<20, normal)
	for _, mode := range []string{"full", "normal-version", "future", "page-type", "max", "floor", "missing-vector", "overflow"} {
		t.Run(mode, func(t *testing.T) {
			p := row
			p.HostMemory = cloneHostMemory(row.HostMemory)
			switch mode {
			case "normal-version":
				p.HostMemory.ProtocolVersion = 0
			case "future":
				p.HostMemory.ProtocolVersion = 2
			case "page-type":
				p.HostMemory.Kind = "transparent"
			case "max":
				p.MemoryBytes = 10 << 30
			case "floor":
				p.PodMemoryLimitBytes = 8 << 30
			case "missing-vector":
				p.HostMemory.HugePools = nil
			case "overflow":
				p.HostMemory.FixedNormalBytes = math.MaxInt64
			}
			_, err := p.Bytes()
			if mode == "full" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
	raw, err := json.Marshal(row.HostMemory)
	require.NoError(t, err)
	raw = []byte(strings.TrimSuffix(string(raw), "}") + `,"future_axis":0}`)
	var decode HostMemoryAllocation
	require.Error(t, json.Unmarshal(raw, &decode))
}

func TestHostMemoryShrinkRetainsFullPoolAndCPU(t *testing.T) {
	_, _, snapshot, _, _, _ := settlementFixture(t)
	m := snapshot.State()
	m.ProtocolVersion = 12
	profile := hostMemoryProfile()
	m.Profile = &profile
	pools := []HugePoolBytes{}
	m.SystemHugePools = &pools
	for i := range *m.Placements {
		row := &(*m.Placements)[i]
		row.CPUAccountingVersion = 1
		row.CommittedCPUMillicores = 2000
		row.PodMemoryLimitBytes = 512 << 20
		row.HostMemory = &HostMemoryAllocation{ProtocolVersion: 1, Kind: HostMemoryHugeFixed, FixedNormalBytes: 512 << 20, MaximumVMBytes: 8 << 30, HugePools: []HugePoolBytes{{2 << 20, 8 << 30}}}
	}
	for i := range m.Holds {
		h := &m.Holds[i]
		row, err := m.Placement(h.Plan.RunnerPodUID)
		require.NoError(t, err)
		h.Plan.PodMemoryLimitBytes = row.PodMemoryLimitBytes
		h.Plan = h.Plan.withHostMemory(row)
		h.SourceID = SourceID(m.Origin, h.Plan)
	}
	require.NoError(t, m.Validate())
	before, err := m.UsedHugePools()
	require.NoError(t, err)
	for i := range *m.Placements {
		(*m.Placements)[i].MemoryBytes = 2 << 30
	}
	// 原完整Hold保留，目标或实际Guest更小不能收敛Host固定物理包。
	require.NoError(t, m.Validate())
	after, err := m.UsedHugePools()
	require.NoError(t, err)
	require.Equal(t, before, after)
	for _, h := range m.Holds {
		normal, err := h.Plan.Bytes()
		require.NoError(t, err)
		physical, err := h.Plan.PhysicalBytes()
		require.NoError(t, err)
		require.EqualValues(t, 512<<20, normal)
		require.EqualValues(t, (8<<30)+(512<<20), physical)
	}
}

func TestHostMemoryExplicitUpgradeRereadsAllOriginalSources(t *testing.T) {
	for _, mode := range []string{"valid", "missing-pod", "replaced-pod", "changed-cpu", "changed-floor", "upgrade-page-type", "lost-reply"} {
		t.Run(mode, func(t *testing.T) {
			f, store := newNodeAPI(t)
			setMemoryNode(f)
			pod, row := hostMemoryPod("one", false)
			row.HostMemory = nil
			f.mu.Lock()
			f.pods["testing/one"] = pod
			f.mu.Unlock()
			ctx := context.Background()
			snapshot, err := store.InitializeAllocations(ctx, "node-rv-1", 1<<30, cpuAccountingProfile(), []Placement{row})
			require.NoError(t, err)
			candidate := row
			candidate.HostMemory = &HostMemoryAllocation{ProtocolVersion: 1, Kind: HostMemoryNormal, HugePools: []HugePoolBytes{}}
			switch mode {
			case "missing-pod":
				f.mu.Lock()
				delete(f.pods, "testing/one")
				f.mu.Unlock()
			case "replaced-pod":
				f.mu.Lock()
				changed := f.pods["testing/one"]
				changed.UID = "other"
				f.pods["testing/one"] = changed
				f.mu.Unlock()
			case "changed-cpu":
				candidate.CommittedCPUMillicores++
			case "changed-floor":
				candidate.MemoryBytes++
			case "upgrade-page-type":
				candidate.HostMemory.Kind = HostMemoryHugeFixed
			case "lost-reply":
				f.mu.Lock()
				f.loseReply = true
				f.mu.Unlock()
			}
			result, err := store.UpgradeMemoryAccounting(ctx, snapshot, hostMemoryProfile(), []Placement{candidate}, []HugePoolBytes{})
			if mode == "valid" {
				require.NoError(t, err)
				require.Equal(t, snapshot.State().Origin, result.State().Origin)
				require.EqualValues(t, 12, result.State().ProtocolVersion)
			} else if mode == "lost-reply" {
				var unknown *UnconfirmedWrite
				require.ErrorAs(t, err, &unknown)
				result, err = store.Load(ctx)
				require.NoError(t, err)
				require.EqualValues(t, 12, result.State().ProtocolVersion)
			} else {
				require.Error(t, err)
				result, err = store.Load(ctx)
				require.NoError(t, err)
				require.Equal(t, snapshot.State(), result.State())
			}
		})
	}
}

func TestHostMemoryBudgetPolicyFreezesEveryHstateAndActualKubelet(t *testing.T) {
	f, _ := newNodeAPI(t)
	setMemoryNode(f)
	profile := hostMemoryProfile()
	digest, err := ProfileSHA256(profile)
	require.NoError(t, err)
	pools, err := NodeHugePools(&f.node)
	require.NoError(t, err)
	p := KubernetesBudgetPolicy{ProtocolVersion: 3, Scope: KubernetesBudgetScope, NodeName: f.node.Name, NodeUID: string(f.node.UID), CapacityBytes: 24 << 30, AllocatableBytes: 8 << 30, SystemReservationBytes: 1 << 30, ProfileSHA256: digest, CapacityCPUMillicores: 8000, AllocatableCPUMillicores: 8000, KubeletVersion: f.node.Status.NodeInfo.KubeletVersion, ResourceSemantics: KubernetesPhysicalResourceSemantics, HugePools: &pools}
	require.NoError(t, p.Inspect(&f.node, profile, 1<<30))
	changed := f.node.DeepCopy()
	changed.Status.Allocatable["hugepages-1Gi"] = resource.MustParse("1Gi")
	require.Error(t, p.Inspect(changed, profile, 1<<30))
	changed = f.node.DeepCopy()
	changed.Status.NodeInfo.KubeletVersion = "v1.37.0"
	require.Error(t, p.Inspect(changed, profile, 1<<30))
	p.ProtocolVersion = 2
	require.Error(t, p.Validate(), "旧policy不能夹带新轴")
}
