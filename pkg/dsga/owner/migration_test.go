package owner

import (
	"context"
	"encoding/json"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	vmfake "github.com/neondatabase/autoscaling/neonvm/client/clientset/versioned/fake"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	"os"
	"testing"
)

func TestOwnerMigrationOriginalUIDReplayDoesNotRequireFreshSourceOrCRD(t *testing.T) {
	raw, err := os.ReadFile("../journal/testdata/migration-no-resume.json")
	require.NoError(t, err)
	var fixture struct {
		Model   journal.Model `json:"model"`
		Journal string        `json:"journal"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	m := fixture.Model
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Namespace: "testing", Name: "vm-name", UID: types.UID(m.VMUID), ResourceVersion: "current", Generation: m.Migration.Source.VMGeneration + 1, Annotations: map[string]string{control.ModeAnnotation: "1:" + m.Incarnation, control.JournalAnnotation: fixture.Journal}}, Spec: vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{ProtocolVersion: 1, RuntimeContractVersion: 1, VMUID: m.VMUID, Incarnation: m.Incarnation, ComputeInstanceID: m.PGInstance.ComputeInstanceID, ConfigSecretUID: "config-uid", Ready: true}, Guest: vmv1.Guest{CPUs: vmv1.CPUs{Min: 500, Use: 1500, Max: 2000}}, PodResources: core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}}}, Status: vmv1.VirtualMachineStatus{Phase: vmv1.VmMigrating}}
	binding := journal.Binding{Namespace: vm.Namespace, Name: vm.Name, VMUID: vm.UID, Incarnation: m.Incarnation}
	snapshot, err := journal.Inspect(vm, binding)
	require.NoError(t, err)
	clients := vmfake.NewSimpleClientset(vm)
	store, err := journal.NewStore(clients.NeonvmV1().VirtualMachines(vm.Namespace), binding)
	require.NoError(t, err)
	selector := control.MigrationSelector{Name: m.Migration.Migration.Name, UID: m.Migration.Migration.UID}
	replay, d, handled, err := migrationReplaySnapshot(context.Background(), store, snapshot, m.Owner, selector)
	require.NoError(t, err)
	require.True(t, handled)
	require.Equal(t, journal.Replayed, d)
	require.Equal(t, m.Migration, replay.State().Migration)
	selector.UID = "replacement"
	_, d, handled, err = migrationReplaySnapshot(context.Background(), store, snapshot, m.Owner, selector)
	require.NoError(t, err)
	require.True(t, handled)
	require.Equal(t, journal.Conflict, d)
	require.Len(t, clients.Actions(), 1, "原Store只读fresh GET仍保留")
	for _, action := range clients.Actions() {
		require.Equal(t, "get", action.GetVerb())
		require.Equal(t, "virtualmachines", action.GetResource().Resource)
	}
}
func TestOwnerMigrationCRDUsesActualUIDOwnerAndOriginalRequest(t *testing.T) {
	raw, err := os.ReadFile("../journal/testdata/migration-no-resume.json")
	require.NoError(t, err)
	var fixture struct {
		Model journal.Model `json:"model"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	m := fixture.Model
	request := m.Migration.Request
	yes := true
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Namespace: "testing", Name: "vm-name", UID: types.UID(m.VMUID)}, Spec: vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{Incarnation: m.Incarnation, ComputeInstanceID: request.ComputeInstanceID}}}
	original := &vmv1.VirtualMachineMigration{ObjectMeta: metav1.ObjectMeta{Namespace: vm.Namespace, Name: m.Migration.Migration.Name, UID: types.UID(m.Migration.Migration.UID), ResourceVersion: "actual", OwnerReferences: []metav1.OwnerReference{{APIVersion: vmv1.SchemeGroupVersion.String(), Kind: "VirtualMachine", Name: vm.Name, UID: vm.UID, Controller: &yes}}}, Spec: vmv1.VirtualMachineMigrationSpec{VmName: vm.Name, DSGA: &request}}
	selector := control.MigrationSelector{Name: original.Name, UID: string(original.UID)}
	_, err = migrationCRDRequest(original, vm, selector)
	require.NoError(t, err)
	for _, mode := range []string{"uid", "owner", "postcopy", "boot-binding", "missing"} {
		t.Run(mode, func(t *testing.T) {
			v := original.DeepCopy()
			switch mode {
			case "uid":
				v.UID = "replacement"
			case "owner":
				v.OwnerReferences[0].UID = "replacement"
			case "postcopy":
				v.Spec.AllowPostCopy = true
			case "boot-binding":
				v.Spec.DSGA.ComputeInstanceID = "replacement"
			case "missing":
				v.Spec.DSGA = nil
			}
			_, err := migrationCRDRequest(v, vm, selector)
			require.Error(t, err)
		})
	}
}
