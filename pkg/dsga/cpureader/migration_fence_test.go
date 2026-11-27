package cpureader

import (
	"context"
	"encoding/json"
	"errors"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	vmfake "github.com/neondatabase/autoscaling/neonvm/client/clientset/versioned/fake"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
	corefake "k8s.io/client-go/kubernetes/fake"
	"os"
	"testing"
)

func TestMigrationNoResumeCannotPublishCPUFromOldSourceOrCachedTrue(t *testing.T) {
	raw, err := os.ReadFile("../journal/testdata/migration-no-resume.json")
	require.NoError(t, err)
	var fixture struct {
		Model   journal.Model `json:"model"`
		Journal string        `json:"journal"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	m := fixture.Model
	mode := vmv1.CpuScalingModeSysfs
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Namespace: "testing", Name: "vm-name", UID: types.UID(m.VMUID), Generation: m.Migration.Source.VMGeneration, ResourceVersion: "1", Annotations: map[string]string{control.ModeAnnotation: "1:" + m.Incarnation, control.JournalAnnotation: fixture.Journal}}, Spec: vmv1.VirtualMachineSpec{CpuScalingMode: &mode, DSGABootstrap: &vmv1.DSGABootstrap{ProtocolVersion: 1, RuntimeContractVersion: 1, Incarnation: m.Incarnation, VMUID: m.VMUID, ComputeInstanceID: m.PGInstance.ComputeInstanceID, ConfigSecretUID: "config-uid", Ready: true}}, Status: vmv1.VirtualMachineStatus{Phase: vmv1.VmRunning, PodName: m.Migration.Source.RunnerPod.Name}}
	vm.Spec.Guest.CPUs = vmv1.CPUs{Min: 500, Use: 500, Max: 2000}
	vm.Spec.PodResources = core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}}
	vms := vmfake.NewSimpleClientset(vm)
	core := corefake.NewSimpleClientset()
	reader, err := New(core.CoreV1(), vms.NeonvmV1())
	require.NoError(t, err)
	observed, err := reader.Observe(context.Background(), journal.Binding{Namespace: vm.Namespace, Name: vm.Name, VMUID: vm.UID, Incarnation: m.Incarnation}, m.PGInstance.ComputeInstanceID)
	require.Nil(t, observed)
	require.True(t, errors.Is(err, ErrPending))
	require.Empty(t, core.Actions(), "源封存后不再沿旧Birth/Pod地址调用Kernel来开放路由")
}
