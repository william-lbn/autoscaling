//go:build linux

package main

import (
	"context"
	"encoding/json"
	"errors"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	vmfake "github.com/neondatabase/autoscaling/neonvm/client/clientset/versioned/fake"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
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

func TestMigrationNoResumeBlocksOriginalRunnerReadAndLateCPUWrite(t *testing.T) {
	raw, err := os.ReadFile("../../pkg/dsga/journal/testdata/migration-no-resume.json")
	require.NoError(t, err)
	var fixture struct {
		Model   journal.Model `json:"model"`
		Journal string        `json:"journal"`
	}
	require.NoError(t, json.Unmarshal(raw, &fixture))
	m := fixture.Model
	id := m.Migration.Source.CPU.Identity
	mode := vmv1.CpuScalingModeSysfs
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Namespace: "testing", Name: "vm-name", UID: types.UID(m.VMUID), Generation: m.Migration.Source.VMGeneration, ResourceVersion: "1", Annotations: map[string]string{control.ModeAnnotation: "1:" + m.Incarnation, control.JournalAnnotation: fixture.Journal}}, Spec: vmv1.VirtualMachineSpec{CpuScalingMode: &mode, DSGABootstrap: &vmv1.DSGABootstrap{ProtocolVersion: 1, RuntimeContractVersion: 1, Incarnation: m.Incarnation, VMUID: m.VMUID, ComputeInstanceID: m.PGInstance.ComputeInstanceID, ConfigSecretUID: "config-uid", Ready: true}, Guest: vmv1.Guest{CPUs: vmv1.CPUs{Min: 500, Use: 500, Max: 2000}}, PodResources: core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}}}, Status: vmv1.VirtualMachineStatus{Phase: vmv1.VmRunning, PodName: m.Migration.Source.RunnerPod.Name}}
	vms := vmfake.NewSimpleClientset(vm)
	core := corefake.NewSimpleClientset()
	read := managedCPUAuthoritySources(id, 500, 2000, "2", vms.NeonvmV1(), core.CoreV1(), vm.Namespace, vm.Name, vm.Status.PodName, false, nil, nil)
	require.True(t, errors.Is(read(context.Background(), runnercpu.Command{}, 0), errManagedCPUMigrationFenced))
	require.Empty(t, core.Actions())
	write := managedCPUAuthoritySources(id, 500, 2000, "2", vms.NeonvmV1(), core.CoreV1(), vm.Namespace, vm.Name, vm.Status.PodName, true, nil, nil)
	command := runnercpu.Command{ProtocolVersion: 1, Identity: id, Generation: vm.Generation}
	require.True(t, errors.Is(write(context.Background(), command, 500), errManagedCPUMigrationFenced))
	require.Empty(t, core.Actions(), "迟到旧请求不能先查新Pod再写quota")
}
