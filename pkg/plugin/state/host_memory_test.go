package state

import (
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/api"
	"github.com/neondatabase/autoscaling/pkg/util"
	"github.com/stretchr/testify/require"
	"k8s.io/apimachinery/pkg/api/resource"
	"testing"
)

func TestHostNormalAccountingKeepsGuestElasticTargetIndependent(t *testing.T) {
	pod := Pod{UID: "original", HostMemoryAccountingVersion: 1, HostNormalCommitted: 512 << 20, HostGuestMaximum: 8 << 30, Mem: PodResources[api.Bytes]{Reserved: 1 << 30, Requested: 2 << 30, Overcommit: resource.NewQuantity(1, resource.DecimalSI)}}
	view := pod.hostMemory()
	require.EqualValues(t, 512<<20, view.Reserved)
	require.EqualValues(t, 1<<30, pod.Mem.Reserved)
	pod.Mem.Requested = 8 << 30
	view = pod.hostMemory()
	require.EqualValues(t, 512<<20, view.Requested)
}

func TestHostNormalNodeAddReconcileAndRemovePreserveGuestBudget(t *testing.T) {
	node := NodeStateFromParams("node", 4000, 8<<30, 0.8, map[string]string{})
	pod := Pod{UID: "original", NamespacedName: util.NamespacedName{Namespace: "ns", Name: "pod"}, HostMemoryAccountingVersion: 1, HostNormalCommitted: 512 << 20, HostGuestMaximum: 8 << 30,
		CPU: PodResources[vmv1.MilliCPU]{Reserved: 500, Requested: 500, Overcommit: resource.NewQuantity(1, resource.DecimalSI)}, Mem: PodResources[api.Bytes]{Reserved: 1 << 30, Requested: 2 << 30, Overcommit: resource.NewQuantity(4, resource.DecimalSI)}}
	node.AddPod(pod)
	require.EqualValues(t, 512<<20, node.Mem.Reserved)
	require.EqualValues(t, 1<<30, pod.Mem.Reserved)
	require.True(t, node.ReconcilePodReserved(&pod))
	require.EqualValues(t, 2<<30, pod.Mem.Reserved)
	require.EqualValues(t, 512<<20, node.Mem.Reserved)
	pod.Mem.Requested = 1 << 30
	require.True(t, node.ReconcilePodReserved(&pod))
	require.EqualValues(t, 512<<20, node.Mem.Reserved)
	pod.Mem.Requested = 10 << 30
	require.False(t, node.ReconcilePodReserved(&pod))
	require.EqualValues(t, 1<<30, pod.Mem.Reserved)
	require.EqualValues(t, 512<<20, node.Mem.Reserved)
	require.True(t, node.RemovePod(pod.UID))
	require.Zero(t, node.Mem.Reserved, "本地view删除不替代原Host wholePod退出证明")
}
