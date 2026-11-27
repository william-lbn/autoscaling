package controllers

import (
	"context"
	"encoding/json"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	meta "k8s.io/apimachinery/pkg/api/meta"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"os"
	"sigs.k8s.io/controller-runtime/pkg/client"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
	"testing"
)

func TestMigrationDirectWALFencePreventsSourceCreationBeforeBootstrapSideEffects(t *testing.T) {
	raw, err := os.ReadFile("../../dsga/journal/testdata/migration-no-resume.json")
	require.NoError(t, err)
	var fixture struct {
		Model         journal.Model `json:"model"`
		Journal       string        `json:"journal"`
		BeforeJournal string        `json:"before_journal"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	m := fixture.Model
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Namespace: "testing", Name: "vm-name", UID: types.UID(m.VMUID), ResourceVersion: "fresh", Generation: m.Migration.Source.VMGeneration, Annotations: map[string]string{control.ModeAnnotation: "1:" + m.Incarnation, control.JournalAnnotation: fixture.Journal}}, Spec: vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{ProtocolVersion: 1, RuntimeContractVersion: 1, Incarnation: m.Incarnation, VMUID: m.VMUID, ComputeInstanceID: m.PGInstance.ComputeInstanceID, ConfigSecretUID: "config-uid", Ready: true}}, Status: vmv1.VirtualMachineStatus{Phase: vmv1.VmPending}}
	vm.Spec.Guest.CPUs = vmv1.CPUs{Min: 500, Use: 500, Max: 2000}
	vm.Spec.PodResources = core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}}
	scheme := runtime.NewScheme()
	require.NoError(t, vmv1.AddToScheme(scheme))
	require.NoError(t, core.AddToScheme(scheme))
	api := fake.NewClientBuilder().WithScheme(scheme).WithObjects(vm).Build()
	r := VMReconciler{Client: api, APIReader: api, Scheme: scheme}
	cached := vm.DeepCopy()
	cached.Annotations[control.JournalAnnotation] = fixture.BeforeJournal
	cached.ResourceVersion = "before"
	require.NoError(t, r.doReconcile(context.Background(), cached), "missed fence would enter nil Config/IPAM or read/create bootstrap inputs")
	require.Empty(t, cached.Status.PodName, "不可先生成新source名字")
	condition := meta.FindStatusCondition(cached.Status.Conditions, "DSGACPUEntitlementReady")
	require.NotNil(t, condition)
	require.Equal(t, metav1.ConditionFalse, condition.Status)
	var pods core.PodList
	var secrets core.SecretList
	require.NoError(t, api.List(context.Background(), &pods, client.InNamespace(vm.Namespace)))
	require.NoError(t, api.List(context.Background(), &secrets, client.InNamespace(vm.Namespace)))
	require.Empty(t, pods.Items)
	require.Empty(t, secrets.Items)
}
