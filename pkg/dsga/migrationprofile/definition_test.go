package migrationprofile

import (
	"bytes"
	"compress/zlib"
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
	kubefake "k8s.io/client-go/kubernetes/fake"
	ktesting "k8s.io/client-go/testing"
	"strings"
	"testing"
)

func definitionFixture() Definition {
	return Definition{ProtocolVersion: 1, Scope: Scope, ID: "portable-component-only", Architecture: "amd64", RuntimeContractVersion: 1, QEMU: QEMUABI{Accelerator: "tcg", BinarySHA256: strings.Repeat("ab", 32), Version: [3]uint32{8, 1, 5}, MachineType: "pc-q35-8.1", CPUModel: "qemu64", ExpandedCPUModelSHA256: strings.Repeat("cd", 32)}, GuestKernelSHA256: strings.Repeat("ef", 32), RootDiskMode: RootDiskFullPrecopy, NetworkMode: NetworkSingleReady, SourceExitMode: SourceExitBeforeTarget}
}
func TestPortableDefinitionFreezesDistinctAxesAndRejectsAmbiguousCPU(t *testing.T) {
	for _, mode := range []string{"valid-cpu1", "valid-host2", "legacy-runtime", "future-runtime", "future-definition", "machine-alias", "machine-version", "cpu-host", "cpu-max", "cpu-base", "cpu-inject", "no-cpu-evidence", "bad-qemu-sha", "incremental-disk", "dual-ready", "no-source-wait", "architecture"} {
		t.Run(mode, func(t *testing.T) {
			d := definitionFixture()
			switch mode {
			case "valid-host2":
				d.RuntimeContractVersion = 2
			case "legacy-runtime":
				d.RuntimeContractVersion = 0
			case "future-runtime":
				d.RuntimeContractVersion = 3
			case "future-definition":
				d.ProtocolVersion = 2
			case "machine-alias":
				d.QEMU.MachineType = "q35"
			case "machine-version":
				d.QEMU.MachineType = "pc-q35-9.0"
			case "cpu-host":
				d.QEMU.CPUModel = "host"
			case "cpu-max":
				d.QEMU.CPUModel = "max"
			case "cpu-base":
				d.QEMU.CPUModel = "base"
			case "cpu-inject":
				d.QEMU.CPUModel = "qemu64,+host-phys-bits"
			case "no-cpu-evidence":
				d.QEMU.ExpandedCPUModelSHA256 = ""
			case "bad-qemu-sha":
				d.QEMU.BinarySHA256 = strings.Repeat("AB", 32)
			case "incremental-disk":
				d.RootDiskMode = "incremental"
			case "dual-ready":
				d.NetworkMode = "both-ready"
			case "no-source-wait":
				d.SourceExitMode = "qmp-stop-only"
			case "architecture":
				d.Architecture = "arm64"
			}
			args, err := d.QEMUArguments()
			if strings.HasPrefix(mode, "valid-") {
				require.NoError(t, err)
				require.Equal(t, []string{"-machine", "pc-q35-8.1", "-cpu", "qemu64,enforce=on"}, args)
			} else {
				require.Error(t, err)
				require.Nil(t, args)
			}
		})
	}
	d := definitionFixture()
	raw, err := Encode(d)
	require.NoError(t, err)
	var parsed Definition
	require.NoError(t, json.Unmarshal(raw, &parsed))
	require.Equal(t, d, parsed)
	require.Error(t, json.Unmarshal([]byte(strings.TrimSuffix(string(raw), "}")+`,"qualified":true}`), &parsed))
	require.Error(t, json.Unmarshal([]byte(`null`), &parsed))
}

type readerFixture struct {
	reader *Reader
	store  *journal.Store
	vm     *vmv1.VirtualMachine
	cm     *core.ConfigMap
	core   *kubefake.Clientset
	vms    *vmfake.Clientset
}

func profileReaderFixture(t *testing.T) *readerFixture {
	t.Helper()
	d := definitionFixture()
	blob, err := Encode(d)
	require.NoError(t, err)
	immutable := true
	cm := &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "portable-profile", UID: "profile-original-uid", ResourceVersion: "7"}, Immutable: &immutable, Data: map[string]string{ConfigMapKey: string(blob)}}
	incarnation := strings.Repeat("1", 32)
	model, err := journal.New("vm-one", incarnation, "owner-one")
	require.NoError(t, err)
	raw, err := json.Marshal(model)
	require.NoError(t, err)
	var zipped bytes.Buffer
	z := zlib.NewWriter(&zipped)
	_, err = z.Write(raw)
	require.NoError(t, err)
	require.NoError(t, z.Close())
	encoded, err := json.Marshal(map[string]any{"version": 1, "encoding": "zlib-v1", "incarnation": incarnation, "sha256": ContentSHA256(raw), "data": zipped.Bytes()})
	require.NoError(t, err)
	mode := vmv1.CpuScalingModeSysfs
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Namespace: "ns", Name: "vm", UID: "vm-one", ResourceVersion: "9", Generation: 3, Annotations: map[string]string{control.ModeAnnotation: "1:" + incarnation, control.JournalAnnotation: string(encoded)}}, Spec: vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{ProtocolVersion: 1, RuntimeContractVersion: 1, VMUID: "vm-one", ConfigSecretUID: "config-original", Incarnation: incarnation, ComputeInstanceID: "compute-original", Ready: true, MigrationProfile: &vmv1.DSGAMigrationProfileReference{ProtocolVersion: 1, Name: cm.Name, UID: string(cm.UID), SHA256: ContentSHA256(blob)}}, CpuScalingMode: &mode, Guest: vmv1.Guest{CPUs: vmv1.CPUs{Min: 500, Use: 500, Max: 2000}}, PodResources: core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}, Limits: core.ResourceList{core.ResourceCPU: resource.MustParse("2")}}}}
	client := kubefake.NewSimpleClientset(cm)
	vms := vmfake.NewSimpleClientset(vm)
	store, err := journal.NewStore(vms.NeonvmV1().VirtualMachines(vm.Namespace), journal.Binding{Namespace: vm.Namespace, Name: vm.Name, VMUID: vm.UID, Incarnation: incarnation})
	require.NoError(t, err)
	reader, err := New(client.CoreV1())
	require.NoError(t, err)
	return &readerFixture{reader, store, vm, cm, client, vms}
}
func TestOriginalDefinitionReaderBindsRealUIDBytesAndBothVMLoads(t *testing.T) {
	for _, mode := range []string{"valid", "foreign-uid", "not-immutable", "bad-data", "extra-data", "binary-data", "missing", "runtime-mismatch", "retarget-reference", "generation-changed", "spec-changed", "nil-selection", "cancelled"} {
		t.Run(mode, func(t *testing.T) {
			f := profileReaderFixture(t)
			ctx := context.Background()
			cm := f.cm.DeepCopy()
			switch mode {
			case "foreign-uid":
				cm.UID = "replacement"
			case "not-immutable":
				no := false
				cm.Immutable = &no
			case "bad-data":
				cm.Data[ConfigMapKey] += " "
			case "extra-data":
				cm.Data["extra"] = "unknown"
			case "binary-data":
				cm.BinaryData = map[string][]byte{"extra": {1}}
			case "missing":
				require.NoError(t, f.core.CoreV1().ConfigMaps("ns").Delete(ctx, cm.Name, metav1.DeleteOptions{}))
				cm = nil
			case "runtime-mismatch":
				d := definitionFixture()
				d.RuntimeContractVersion = 2
				raw, err := Encode(d)
				require.NoError(t, err)
				cm.Data[ConfigMapKey] = string(raw)
				vm := f.vm.DeepCopy()
				vm.Spec.DSGABootstrap.MigrationProfile.SHA256 = ContentSHA256(raw)
				_, err = f.vms.NeonvmV1().VirtualMachines("ns").Update(ctx, vm, metav1.UpdateOptions{})
				require.NoError(t, err)
			case "nil-selection":
				vm := f.vm.DeepCopy()
				vm.Spec.DSGABootstrap.MigrationProfile = nil
				_, err := f.vms.NeonvmV1().VirtualMachines("ns").Update(ctx, vm, metav1.UpdateOptions{})
				require.NoError(t, err)
			case "cancelled":
				c, cancel := context.WithCancel(ctx)
				cancel()
				ctx = c
			}
			if cm != nil {
				_, err := f.core.CoreV1().ConfigMaps("ns").Update(context.Background(), cm, metav1.UpdateOptions{})
				require.NoError(t, err)
			}
			if mode == "retarget-reference" || mode == "generation-changed" || mode == "spec-changed" {
				f.core.PrependReactor("get", "configmaps", func(a ktesting.Action) (bool, runtime.Object, error) {
					changed := f.vm.DeepCopy()
					switch mode {
					case "retarget-reference":
						changed.Spec.DSGABootstrap.MigrationProfile.UID = "replacement"
					case "generation-changed":
						changed.Generation++
					case "spec-changed":
						changed.Spec.Guest.CPUs.Use = 1000
					}
					_, err := f.vms.NeonvmV1().VirtualMachines("ns").Update(context.Background(), changed, metav1.UpdateOptions{})
					require.NoError(t, err)
					return false, nil, nil
				})
			}
			snapshot, err := f.reader.Observe(ctx, f.store)
			if mode == "valid" {
				require.NoError(t, err)
				require.NoError(t, snapshot.ValidateForOriginalVM(f.vm))
				require.Equal(t, definitionFixture(), snapshot.Definition())
				require.Equal(t, "7", snapshot.ConfigMapResourceVersion())
				require.Equal(t, f.cm.Data[ConfigMapKey], string(snapshot.Raw()))
				raw := snapshot.Raw()
				raw[0] = '!'
				require.NotEqual(t, raw, snapshot.Raw())
				ref := snapshot.Reference()
				ref.UID = "changed"
				require.NotEqual(t, ref, snapshot.Reference())
				require.True(t, digest(snapshot.ContentSHA256()))
			} else {
				require.Error(t, err)
				require.Nil(t, snapshot)
			}
		})
	}
}
