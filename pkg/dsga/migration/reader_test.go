package migration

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
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	corefake "k8s.io/client-go/kubernetes/fake"
	kubetest "k8s.io/client-go/testing"
	"os"
	"testing"
)

func TestOriginalMigrationStatusIgnoresCRDCompletedAndNeverMutates(t *testing.T) {
	raw, err := os.ReadFile("../journal/testdata/migration-no-resume.json")
	require.NoError(t, err)
	var fixture struct {
		Model         journal.Model `json:"model"`
		Journal       string        `json:"journal"`
		BeforeJournal string        `json:"before_journal"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	m := fixture.Model
	op := m.Migration
	for _, mode := range []string{"source-intent", "awaiting-owner", "wrong-uid", "wrong-owner", "wrong-request", "source-rv-changed"} {
		t.Run(mode, func(t *testing.T) {
			encoded := fixture.Journal
			if mode == "awaiting-owner" {
				encoded = fixture.BeforeJournal
			}
			vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Name: "vm-name", Namespace: "testing", UID: types.UID(m.VMUID), ResourceVersion: "17", Generation: op.Source.VMGeneration, Annotations: map[string]string{control.ModeAnnotation: "1:" + m.Incarnation, control.JournalAnnotation: encoded}}, Spec: vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{ProtocolVersion: 1, RuntimeContractVersion: 1, Ready: true, VMUID: m.VMUID, Incarnation: m.Incarnation, ComputeInstanceID: op.Request.ComputeInstanceID, ConfigSecretUID: "config-uid"}}}
			vm.Spec.Guest.CPUs = vmv1.CPUs{Min: 500, Use: 500, Max: 2000}
			vm.Spec.PodResources = core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}}
			yes := true
			request := op.Request
			crd := &vmv1.VirtualMachineMigration{ObjectMeta: metav1.ObjectMeta{Name: op.Migration.Name, Namespace: vm.Namespace, UID: types.UID(op.Migration.UID), ResourceVersion: "21", OwnerReferences: []metav1.OwnerReference{{APIVersion: "vm.neon.tech/v1", Kind: "VirtualMachine", Name: vm.Name, UID: vm.UID, Controller: &yes}}}, Spec: vmv1.VirtualMachineMigrationSpec{VmName: vm.Name, DSGA: &request}, Status: vmv1.VirtualMachineMigrationStatus{DSGA: &vmv1.DSGAMigrationStatus{ProtocolVersion: 1, Stage: vmv1.DSGAMigrationCompleted, ReadyForSQLAcceptance: true}}}
			if mode == "wrong-uid" {
				crd.UID = "replacement"
			}
			if mode == "wrong-owner" {
				crd.OwnerReferences[0].UID = "replacement"
			}
			if mode == "wrong-request" {
				crd.Spec.DSGA.RequestID = "replacement"
			}
			api := vmfake.NewSimpleClientset(vm, crd)
			reads := 0
			if mode == "source-rv-changed" {
				api.PrependReactor("get", "virtualmachines", func(action kubetest.Action) (bool, runtime.Object, error) {
					reads++
					copy := vm.DeepCopy()
					if reads > 1 {
						copy.ResourceVersion = "18"
					}
					return true, copy, nil
				})
			}
			core := corefake.NewSimpleClientset()
			reader, err := New(core.CoreV1(), api.NeonvmV1())
			require.NoError(t, err)
			status, err := reader.Observe(context.Background(), journal.Binding{Namespace: vm.Namespace, Name: vm.Name, VMUID: vm.UID, Incarnation: m.Incarnation}, op.Migration.Name, types.UID(op.Migration.UID))
			switch mode {
			case "source-intent":
				require.NoError(t, err)
				require.Equal(t, vmv1.DSGAMigrationPreparing, status.Stage)
				require.False(t, status.SourceNoResume, "intent不能伪装成原Wait已封存")
				require.False(t, status.ReadyForSQLAcceptance)
			case "awaiting-owner":
				require.NoError(t, err)
				require.Equal(t, vmv1.DSGAMigrationAwaitingOwner, status.Stage)
				require.False(t, status.ReadyForSQLAcceptance, "无WAL不是NoEffect也不是CRD自报Completed")
			case "source-rv-changed":
				require.ErrorIs(t, err, ErrPending)
			default:
				require.Error(t, err)
			}
			for _, action := range api.Actions() {
				require.Equal(t, "get", action.GetVerb())
			}
			require.Empty(t, core.Actions(), "未完成时不猜测/创建target资源")
		})
	}
}
