package hostscheduler

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
)

func upgradeInventory() (hostguard.Model, core.Pod, core.Pod) {
	old := boundedPod("retained", "host-a", "64Mi")
	next := boundedPod("replacement", old.Spec.NodeName, "64Mi")
	old.Spec.SchedulerName = core.DefaultSchedulerName
	next.Spec.SchedulerName = old.Spec.SchedulerName
	old.Finalizers = []string{hostguard.PodProtectionFinalizer}
	old.Status.Phase = core.PodSucceeded
	start := metav1.NewTime(time.Unix(1, 0))
	finish := metav1.NewTime(time.Unix(2, 0))
	old.DeletionTimestamp = &finish
	id := "containerd://abc123"
	old.Status.ContainerStatuses = []core.ContainerStatus{{Name: "app", ContainerID: id, State: core.ContainerState{
		Terminated: &core.ContainerStateTerminated{StartedAt: start, FinishedAt: finish, ContainerID: id}}}}
	next.Status.Phase = core.PodRunning
	m := hostguard.Model{ProtocolVersion: 10, Profile: &hostguard.Profile{}, Placements: &[]hostguard.Placement{{
		Namespace: old.Namespace, PodName: old.Name, PodUID: string(old.UID), MemoryBytes: 64 << 20,
	}}}
	m.Binding.NodeName = old.Spec.NodeName
	return m, *old, *next
}

func TestUpgradeRetiresProtectedSourceBeforeChargingReplacement(t *testing.T) {
	m, old, next := upgradeInventory()
	for _, order := range [][]core.Pod{{old, next}, {next, old}} {
		work, err := planUpgradeWork(m, order)
		require.NoError(t, err)
		require.Equal(t, &old, work.retire)
		require.Nil(t, work.charge)
		require.Len(t, *m.Placements, 1)
	}
}
func TestUpgradeChargesNewBoundPodOnlyOnce(t *testing.T) {
	m, old, next := upgradeInventory()
	m.Placements = &[]hostguard.Placement{}
	work, err := planUpgradeWork(m, []core.Pod{old, next})
	require.NoError(t, err)
	require.Nil(t, work.retire)
	require.Equal(t, &next, work.charge)
	*m.Placements = append(*m.Placements, hostguard.Placement{PodUID: string(next.UID), Namespace: next.Namespace, PodName: next.Name})
	work, err = planUpgradeWork(m, []core.Pod{next})
	require.NoError(t, err)
	require.Equal(t, upgradeWork{}, work)
}
func TestUpgradeNeverReleasesMissingOrDeletingSource(t *testing.T) {
	m, old, _ := upgradeInventory()
	old.Status.Phase = core.PodRunning
	for _, pods := range [][]core.Pod{nil, {old}} {
		work, err := planUpgradeWork(m, pods)
		require.NoError(t, err)
		require.Equal(t, upgradeWork{}, work)
		require.Len(t, *m.Placements, 1)
	}
}
func TestUpgradeRequiresCompleteStopOrOriginalSource(t *testing.T) {
	m, old, _ := upgradeInventory()
	old.Status.ContainerStatuses = nil
	work, err := planUpgradeWork(m, []core.Pod{old})
	require.Error(t, err)
	require.Nil(t, work.retire)
	// A marker permits only the full source-verification path, never an accounting write.
	old.Annotations = map[string]string{hostguard.OrdinaryStopSourceAnnotation: "untrusted"}
	work, err = planUpgradeWork(m, []core.Pod{old})
	require.NoError(t, err)
	require.Equal(t, &old, work.retire)
	require.Len(t, *m.Placements, 1)
}
func TestUpgradeRejectsPodIdentityDrift(t *testing.T) {
	m, old, _ := upgradeInventory()
	for _, change := range []func(*core.Pod){
		func(p *core.Pod) { p.UID = "replacement-uid" },
		func(p *core.Pod) { p.Name = "unexpected" },
		func(p *core.Pod) { p.Namespace = "another" },
		func(p *core.Pod) { p.Spec.NodeName = "host-b" },
		func(p *core.Pod) { p.ResourceVersion = "" },
		func(p *core.Pod) { p.Finalizers = nil },
	} {
		p := old.DeepCopy()
		change(p)
		_, err := planUpgradeWork(m, []core.Pod{*p})
		require.Error(t, err)
	}
}
func TestUpgradeDoesNotTreatVMOrMigrationAsOrdinary(t *testing.T) {
	m, old, next := upgradeInventory()
	for _, k := range []string{"VirtualMachine", "VirtualMachineMigration"} {
		for _, p := range []core.Pod{old, next} {
			p.OwnerReferences = []metav1.OwnerReference{{Kind: k}}
			_, err := planUpgradeWork(m, []core.Pod{p})
			require.Error(t, err)
		}
	}
	(*m.Placements)[0].Managed = true
	_, err := planUpgradeWork(m, []core.Pod{old})
	require.Error(t, err)
}
func TestUpgradeNeverChargesTerminatingReplacement(t *testing.T) {
	m, old, next := upgradeInventory()
	next.DeletionTimestamp = old.DeletionTimestamp
	_, err := planUpgradeWork(m, []core.Pod{next})
	require.Error(t, err)
}
func TestUpgradeKeepsExistingCPUAccountingWhenAddingMemoryAxis(t *testing.T) {
	m, old, next := upgradeInventory()
	m.ProtocolVersion = 11
	m.Profile.CPUAccountingVersion = hostguard.CPUAccountingVersion
	row := &(*m.Placements)[0]
	row.CPUAccountingVersion = hostguard.CPUAccountingVersion
	row.CommittedCPUMillicores = 200
	old.Status.Phase = core.PodFailed
	work, err := planUpgradeWork(m, []core.Pod{next, old})
	require.NoError(t, err)
	require.Equal(t, &old, work.retire)
	require.EqualValues(t, 200, row.CommittedCPUMillicores)
	require.EqualValues(t, 11, m.ProtocolVersion)
}
