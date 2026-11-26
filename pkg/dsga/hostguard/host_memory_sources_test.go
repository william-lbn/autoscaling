package hostguard

import (
	"context"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestHostPhysicalSourceUsesOnlyOriginalNodeVectorAndRawPod(t *testing.T) {
	f, store := newNodeAPI(t)
	setMemoryNode(f)
	pod, row := hostMemoryPod("one", true)
	f.mu.Lock()
	f.pods["testing/one"] = pod
	f.mu.Unlock()
	ctx := context.Background()
	snapshot, err := store.InitializeMemoryAllocations(ctx, "node-rv-1", 1<<30, hostMemoryProfile(), []Placement{row}, []HugePoolBytes{})
	require.NoError(t, err)
	original := plan("vm-one")
	original.Namespace = row.Namespace
	original.VMName = row.VMName
	original.Incarnation = row.Incarnation
	original.RunnerPodUID = row.PodUID
	original.Request.Key.Instance.VMUID = row.VMUID
	original.PodMemoryLimitBytes = row.PodMemoryLimitBytes
	original.HostOverheadBytes = row.HostOverheadBytes
	before := f.patches
	bound, err := BindPlanMemory(ctx, store.core, snapshot.Node(), &pod, original)
	require.NoError(t, err)
	require.EqualValues(t, 1, bound.HostMemoryAccountingVersion)
	require.EqualValues(t, 8<<30, bound.HostHugeReservedMemoryBytes)
	require.Equal(t, original.Request, bound.Request)
	require.Equal(t, before, f.patches, "只读绑定不得分配或抬floor")
	normal, err := bound.Bytes()
	require.NoError(t, err)
	physical, err := bound.PhysicalBytes()
	require.NoError(t, err)
	require.EqualValues(t, 512<<20, normal)
	require.EqualValues(t, (8<<30)+(512<<20), physical)
	host := budget.HostReservation{ProtocolVersion: 3, ReservedMemoryBytes: physical, HostMemoryAccountingVersion: 1, HostNormalReservedMemoryBytes: normal, HostHugePageSizeBytes: 2 << 20, HostHugeReservedMemoryBytes: 8 << 30}
	require.NoError(t, ValidateHostReservationMemory(bound, host))
	for _, mode := range []string{"normal", "huge", "page-size", "future", "total", "legacy"} {
		t.Run(mode, func(t *testing.T) {
			changed := host
			switch mode {
			case "normal":
				changed.HostNormalReservedMemoryBytes++
			case "huge":
				changed.HostHugeReservedMemoryBytes = 4 << 30
			case "page-size":
				changed.HostHugePageSizeBytes = 1 << 30
			case "future":
				changed.HostMemoryAccountingVersion = 2
			case "total":
				changed.ReservedMemoryBytes = 8 << 30
			case "legacy":
				changed.ProtocolVersion = 2
			}
			require.Error(t, ValidateHostReservationMemory(bound, changed))
		})
	}
	changed := bound
	changed.HostHugeReservedMemoryBytes = 4 << 30
	_, err = PlanMemoryForPlacement(changed, row)
	require.Error(t, err)
	f.mu.Lock()
	changedPod := f.pods["testing/one"]
	changedPod.ResourceVersion = "newer"
	f.pods["testing/one"] = changedPod
	f.mu.Unlock()
	_, err = BindPlanMemory(ctx, store.core, snapshot.Node(), &pod, original)
	require.Error(t, err, "同UID的新RV不替代原读取快照")
}

func TestHostPhysicalSourceLegacyTotalCannotSilentlyAcquireAxes(t *testing.T) {
	original := plan("vm-one")
	normal, err := original.Bytes()
	require.NoError(t, err)
	host := budget.HostReservation{ProtocolVersion: 2, ReservedMemoryBytes: normal}
	require.NoError(t, ValidateHostReservationMemory(original, host))
	host.ProtocolVersion = 3
	require.Error(t, ValidateHostReservationMemory(original, host))
	host.ProtocolVersion = 2
	host.HostNormalReservedMemoryBytes = normal
	require.Error(t, ValidateHostReservationMemory(original, host))
}
