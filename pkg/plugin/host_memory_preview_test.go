package plugin

import (
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/api"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostscheduler"
	"github.com/neondatabase/autoscaling/pkg/plugin/state"
	"github.com/neondatabase/autoscaling/pkg/util"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/resource"
	"testing"
)

func TestHostNormalPreviewKeepsMissingOriginalRowsWithoutChangingGuest(t *testing.T) {
	node := state.NodeStateFromParams("node", 4000, 8<<30, 0.8, map[string]string{})
	pod := state.Pod{UID: "live", NamespacedName: util.NamespacedName{Namespace: "ns", Name: "live"}, CPU: state.PodResources[vmv1.MilliCPU]{Reserved: 500, Requested: 500, Overcommit: resource.NewQuantity(1, resource.DecimalSI)}, Mem: state.PodResources[api.Bytes]{Reserved: 1 << 30, Requested: 1 << 30, Overcommit: resource.NewQuantity(1, resource.DecimalSI)}}
	node.AddPod(pod)
	row := func(uid string, normal uint64) hostguard.Placement {
		return hostguard.Placement{Namespace: "ns", PodName: uid, PodUID: uid, MemoryBytes: control.Uint64(normal), HostOverheadBytes: 64 << 20, HostMemory: &hostguard.HostMemoryAllocation{ProtocolVersion: 1, Kind: hostguard.HostMemoryNormal, HugePools: []hostguard.HugePoolBytes{}}}
	}
	candidate := pod
	candidate.Name = "candidate"
	candidate.UID = "candidate"
	applyHostMemoryAllocation(&candidate, row("candidate", 3<<30))
	preview := &hostscheduler.PlacementPreview{HostMemoryAccountingVersion: 1, AllocatableNormalBytes: 8 << 30, SystemNormalBytes: 1 << 30, Held: []hostguard.Placement{row("live", 3<<30), row("missing", 2<<30)}}
	require.True(t, applyHostMemoryPreview(node, candidate, preview))
	require.EqualValues(t, (8<<30)-(1<<30)-(2<<30)-(64<<20), node.Mem.Total)
	require.EqualValues(t, (3<<30)+(64<<20), node.Mem.Reserved)
	var current state.Pod
	for uid, p := range node.Pods() {
		if uid == pod.UID {
			current = p
		}
	}
	require.EqualValues(t, 1<<30, current.Mem.Reserved, "Guest目标不能被Host normal反投影")
	node.AddPod(candidate)
	require.True(t, node.OverBudget(), "cache缺旧行仍不得重复授予普通内存")
}
