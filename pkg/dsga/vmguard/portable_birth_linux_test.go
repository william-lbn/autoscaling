//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"encoding/json"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/migrationprofile"
	"github.com/stretchr/testify/require"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func portableDefinitionModel() migrationprofile.Definition {
	return migrationprofile.Definition{ProtocolVersion: 1, Scope: migrationprofile.Scope, ID: "component-only", Architecture: "amd64", RuntimeContractVersion: 1, QEMU: migrationprofile.QEMUABI{Accelerator: "tcg", BinarySHA256: strings.Repeat("ab", 32), Version: [3]uint32{8, 1, 5}, MachineType: "pc-q35-8.1", CPUModel: "qemu64", ExpandedCPUModelSHA256: strings.Repeat("cd", 32)}, GuestKernelSHA256: strings.Repeat("ef", 32), RootDiskMode: migrationprofile.RootDiskFullPrecopy, NetworkMode: migrationprofile.NetworkSingleReady, SourceExitMode: migrationprofile.SourceExitBeforeTarget}
}
func TestPortableSourceCommandCannotAcquireAnIncomingOrDifferentModel(t *testing.T) {
	for _, mode := range []string{"valid-normal", "valid-host", "cpu-max", "cpu-host", "cpu-extra", "cpu-duplicate", "machine-alias", "machine-duplicate", "machine-backend-normal", "accelerator-fallback", "enable-kvm-shadow", "no-only-migratable", "duplicate-only-migratable", "incoming", "paused", "started", "alias-cpu"} {
		t.Run(mode, func(t *testing.T) {
			d := portableDefinitionModel()
			args := []string{"-runas", "qemu", "-machine", "pc-q35-8.1", "-cpu", "qemu64,enforce=on", "-accel", "tcg", "-only-migratable"}
			switch mode {
			case "valid-host":
				d.RuntimeContractVersion = 2
				args = append(args, "-machine", "memory-backend=dsga-host-base")
			case "cpu-max":
				args[5] = "max"
			case "cpu-host":
				args[5] = "host"
			case "cpu-extra":
				args[5] += ",host-phys-bits=on"
			case "cpu-duplicate":
				args = append(args, "-cpu", "qemu64,enforce=on")
			case "machine-alias":
				args[3] = "q35"
			case "machine-duplicate":
				args = append(args, "-machine", "pc-q35-8.1")
			case "machine-backend-normal":
				args = append(args, "-machine", "memory-backend=dsga-host-base")
			case "accelerator-fallback":
				args[7] = "kvm:tcg"
			case "enable-kvm-shadow":
				args = append(args, "-enable-kvm")
			case "no-only-migratable":
				args = args[:len(args)-1]
			case "duplicate-only-migratable":
				args = append(args, "-only-migratable")
			case "incoming":
				args = append(args, "-incoming", "defer")
			case "paused":
				args = append(args, "-S")
			case "alias-cpu":
				args[4] = "--cpu"
			}
			cmd := exec.Command("/fixed/qemu", args...)
			if mode == "started" {
				cmd.Process = &os.Process{Pid: 123}
			}
			err := verifyPortableQEMUArguments(cmd, d)
			if mode == "valid-normal" || mode == "valid-host" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
func TestPortableWALReadsNeverRepairAndFixedWriterPreservesOriginal(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	s, err := lockState(context.Background(), dir)
	require.NoError(t, err)
	defer s.close()
	before, err := os.ReadDir(dir)
	require.NoError(t, err)
	raw, err := portableRead(s, portableBirthFile)
	require.NoError(t, err)
	require.Nil(t, raw)
	after, err := os.ReadDir(dir)
	require.NoError(t, err)
	require.Len(t, after, len(before))
	original := []byte(`{"original":"birth","sequence":1}`)
	require.NoError(t, portableWriteOnce(s, portableBirthFile, original))
	id, err := portableFileIdentity(s, portableBirthFile, original)
	require.NoError(t, err)
	require.NoError(t, portableWriteOnce(s, portableBirthFile, original))
	same, err := portableFileIdentity(s, portableBirthFile, original)
	require.NoError(t, err)
	require.Equal(t, id, same)
	require.Error(t, portableWriteOnce(s, portableBirthFile, []byte(`{"original":"different"}`)))
	actual, err := portableRead(s, portableBirthFile)
	require.NoError(t, err)
	require.Equal(t, original, actual)
	path := filepath.Join(dir, portableBirthFile)
	require.NoError(t, os.Rename(path, path+".original"))
	require.NoError(t, os.WriteFile(path, original, 0600))
	replaced, err := portableFileIdentity(s, portableBirthFile, original)
	require.NoError(t, err)
	require.NotEqual(t, id, replaced)
	require.NoError(t, os.Remove(path))
	raw, err = portableRead(s, portableBirthFile)
	require.NoError(t, err)
	require.Nil(t, raw)
	_, err = portableFileIdentity(s, portableBirthFile, original)
	require.Error(t, err)
	_, err = os.Stat(path)
	require.True(t, os.IsNotExist(err))
	require.NoError(t, os.Symlink(path+".original", path))
	_, err = portableRead(s, portableBirthFile)
	require.Error(t, err)
	_, err = portableRead(s, "../birth.json")
	require.Error(t, err)
}
func TestPortableLegacyNilRetainsOriginalSourceAndJSONDoesNotRestoreWitness(t *testing.T) {
	r := &Runner{}
	vm := &vmv1.VirtualMachine{Spec: vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{}}}
	value, err := r.freezePortableBirthLocked(context.Background(), nil, vm, nil, initialBootSource{})
	require.NoError(t, err)
	require.Nil(t, value)
	raw, err := json.Marshal(initialBootSource{ProtocolVersion: 2})
	require.NoError(t, err)
	require.False(t, bytes.Contains(raw, []byte("migration_profile")))
	var m *portableBirthEvidence
	require.Error(t, m.recheckLocked(nil, initialBootSource{}))
	m = &portableBirthEvidence{profile: &migrationprofile.Snapshot{}}
	require.Error(t, m.recheckLocked(nil, initialBootSource{}))
	vm.Spec.DSGABootstrap.MigrationProfile = &vmv1.DSGAMigrationProfileReference{ProtocolVersion: 1, Name: "profile", UID: "uid", SHA256: strings.Repeat("ab", 32)}
	_, err = r.freezePortableBirthLocked(context.Background(), nil, vm, nil, initialBootSource{})
	require.Error(t, err)
}
