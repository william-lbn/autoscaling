package hostscheduler

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/types"

	"github.com/neondatabase/autoscaling/internal/dsgatest"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/stretchr/testify/require"
)

func TestSchedulerPrewarmOverlapUsesTwoCompleteHeldPlacements(t *testing.T) {
	ctx := context.Background()
	s, f, n, source := schedulerPodFloorFixture(t)
	target := boundedPod("warm-target", n.Binding.NodeName, "11Gi")
	target.Status.Phase = core.PodRunning
	targetVMUID := types.UID("warm-target-vm-uid")
	f.Mutate(func(f *dsgatest.SchedulerAPI) {
		sourcePod := f.Pods["testing/runner"]
		sourcePod.Status.Phase = core.PodRunning
		owner := sourcePod.OwnerReferences[0].DeepCopy()
		owner.Name, owner.UID = "warm-target-vm", targetVMUID
		target.OwnerReferences = append(target.OwnerReferences, *owner)
		vm := f.VMs["testing/vm"].DeepCopy()
		vm.Name, vm.UID, vm.ResourceVersion = owner.Name, owner.UID, "1"
		vm.Annotations = nil
		vm.Spec.DSGABootstrap = &vmv1.DSGABootstrap{
			ProtocolVersion: 1, Incarnation: strings.Repeat("b", 32), ComputeInstanceID: "target-compute",
		}
		vm.Status = vmv1.VirtualMachineStatus{}
		f.VMs["testing/warm-target-vm"] = vm
		f.Pods["testing/warm-target"] = target.DeepCopy()
	})
	binding := journal.Binding{Namespace: "testing", Name: "warm-target-vm", VMUID: targetVMUID, Incarnation: strings.Repeat("b", 32)}
	j, err := journal.NewStore(f.VM.NeonvmV1().VirtualMachines("testing"), binding)
	require.NoError(t, err)
	initial, err := j.Initialize(ctx, "1", "target-owner")
	require.NoError(t, err)
	_, err = j.ReleaseBootstrap(ctx, initial.ResourceVersion(), "target-config")
	require.NoError(t, err)
	f.Mutate(func(f *dsgatest.SchedulerAPI) {
		vm := f.VMs["testing/warm-target-vm"]
		vm.Status.Phase, vm.Status.Node, vm.Status.PodName = vmv1.VmRunning, n.Binding.NodeName, target.Name
		vm.Status.MemorySize = resource.NewQuantity(7<<30, resource.BinarySI)
	})
	require.NoError(t, s.reconcile(ctx, s.domains[n.Binding.NodeName]))
	toRef := func(p *core.Pod, uid string) PrewarmPlacementRef {
		return PrewarmPlacementRef{
			NodeName: n.Binding.NodeName, NodeUID: string(n.Binding.NodeUID), LeaseUID: string(n.Binding.LeaseUID),
			Namespace: p.Namespace, PodName: p.Name, PodUID: string(p.UID), VMUID: uid,
		}
	}
	sourceRef, targetRef := toRef(source, "vm-uid"), toRef(target, string(targetVMUID))
	require.NoError(t, validatePrewarmOverlapRefs(targetRef.VMUID, sourceRef, targetRef))
	require.Error(t, validatePrewarmOverlapRefs(sourceRef.VMUID, sourceRef, targetRef))
	require.Error(t, validatePrewarmOverlapRefs(sourceRef.VMUID, sourceRef, sourceRef))
	first, err := s.readPrewarmPlacement(ctx, sourceRef, nil)
	require.NoError(t, err)
	second, err := s.readPrewarmPlacement(ctx, targetRef, nil)
	require.NoError(t, err)
	for _, row := range []overlapReadback{first, second} {
		bytes, err := row.held.Placement.Bytes()
		require.NoError(t, err)
		require.EqualValues(t, 11<<30, bytes)
	}
	snapshot, err := s.domains[n.Binding.NodeName].store.Load(ctx)
	require.NoError(t, err)
	total, err := snapshot.State().UsedBytes()
	require.NoError(t, err)
	require.EqualValues(t, 23<<30, total)
	require.Error(t, confirmPrewarmOverlapSource(first, second))
	require.NoError(t, confirmPrewarmOverlapSource(first, first))
	f.Mutate(func(f *dsgatest.SchedulerAPI) {
		var ledger hostguard.Model
		require.NoError(t, json.Unmarshal([]byte(f.Node.Annotations[hostguard.LedgerAnnotation]), &ledger))
		rows := []hostguard.Placement{first.held.Placement}
		ledger.Placements = &rows
		raw, err := json.Marshal(ledger)
		require.NoError(t, err)
		f.Node.Annotations[hostguard.LedgerAnnotation] = string(raw)
	})
	_, err = s.readPrewarmPlacement(ctx, targetRef, nil)
	require.ErrorContains(t, err, "not fully held")
}
