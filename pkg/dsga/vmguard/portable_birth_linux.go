//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/migrationprofile"
	"os/exec"
	"strings"
)

const portableBirthFile = "migration-profile-origin.json"

// 独立轴，只描述源出生选择；不是Target授权、有效CPU证明或迁移许可。
type portableBirthRecord struct {
	ProtocolVersion          uint32                             `json:"protocol_version"`
	Scope                    string                             `json:"scope"`
	Identity                 Identity                           `json:"identity"`
	BirthClaim               budget.ObjectRef                   `json:"birth_claim"`
	BirthSHA256              string                             `json:"birth_sha256"`
	Owner                    journal.Owner                      `json:"owner"`
	LeaseUID                 string                             `json:"lease_uid"`
	HostBinding              hostguard.Binding                  `json:"host_binding"`
	HostOrigin               string                             `json:"host_origin"`
	Profile                  vmv1.DSGAMigrationProfileReference `json:"profile"`
	DefinitionBytes          []byte                             `json:"definition_bytes"`
	ConfigMapResourceVersion string                             `json:"config_map_resource_version"`
	VMGeneration             int64                              `json:"vm_generation"`
	FrozenSpecSHA256         string                             `json:"frozen_spec_sha256"`
	CommandSHA256            string                             `json:"command_sha256"`
	LaunchNonce              string                             `json:"launch_nonce"`
	QEMUDevice               uint64                             `json:"qemu_device"`
	QEMUInode                uint64                             `json:"qemu_inode"`
	QEMUSHA256               string                             `json:"qemu_sha256"`
	KernelSHA256             string                             `json:"kernel_sha256"`
	OriginalVMUUIDSeed       string                             `json:"original_vm_uuid_seed"`
}
type portableBirthEvidence struct {
	record  portableBirthRecord
	rawSHA  string
	file    [3]uint64
	profile *migrationprofile.Snapshot
}

func verifyPortableQEMUArguments(cmd *exec.Cmd, d migrationprofile.Definition) error {
	if cmd == nil || cmd.Process != nil || d.Validate() != nil {
		return fmt.Errorf("unstarted original portable QEMU command required")
	}
	cpu, machine, accelerator, migratable, backing := 0, 0, 0, 0, 0
	for i := 1; i < len(cmd.Args); i++ {
		flag := cmd.Args[i]
		if flag == "-incoming" || flag == "--incoming" || flag == "-S" {
			return fmt.Errorf("original source birth cannot become a paused incoming target")
		}
		if flag == "-M" || flag == "--machine" || flag == "--cpu" || flag == "--accel" || flag == "-enable-kvm" || flag == "--enable-kvm" || strings.HasPrefix(flag, "-cpu=") || strings.HasPrefix(flag, "-machine=") || strings.HasPrefix(flag, "-accel=") {
			return fmt.Errorf("portable command alias/override is forbidden")
		}
		if flag == "-only-migratable" {
			migratable++
			continue
		}
		if flag != "-cpu" && flag != "-machine" && flag != "-accel" {
			continue
		}
		if i+1 >= len(cmd.Args) {
			return fmt.Errorf("portable command field incomplete")
		}
		i++
		v := cmd.Args[i]
		switch flag {
		case "-cpu":
			cpu++
			if v != d.QEMU.CPUModel+",enforce=on" {
				return fmt.Errorf("portable named CPU changed")
			}
		case "-accel":
			accelerator++
			if v != d.QEMU.Accelerator {
				return fmt.Errorf("portable accelerator changed")
			}
		case "-machine":
			if v == d.QEMU.MachineType {
				machine++
			} else if d.RuntimeContractVersion == vmv1.RuntimeContractHostHuge && v == "memory-backend=dsga-host-base" {
				backing++
			} else {
				return fmt.Errorf("portable machine or independent backing changed")
			}
		}
	}
	if cpu != 1 || machine != 1 || accelerator != 1 || migratable != 1 || backing > 1 {
		return fmt.Errorf("portable CPU/machine/accelerator must be unique")
	}
	return nil
}
func (r *Runner) freezePortableBirthLocked(ctx context.Context, s *lockedState, vm *vmv1.VirtualMachine, cmd *exec.Cmd, source initialBootSource) (*portableBirthEvidence, error) {
	if ctx == nil || ctx.Err() != nil || r == nil || vm == nil || vm.Spec.DSGABootstrap == nil {
		return nil, ErrUnknown
	}
	ref := vm.Spec.DSGABootstrap.MigrationProfile
	l, ok := r.initial.(*linuxInitialLifecycle)
	if ref == nil {
		if ok && l != nil {
			l.mu.Lock()
			profile := l.profile
			l.mu.Unlock()
			if profile != nil {
				return nil, fmt.Errorf("portable selection cannot disappear")
			}
		}
		return nil, nil
	}
	if !ok || l == nil {
		return nil, ErrUnknown
	}
	l.mu.Lock()
	selected, profile := l.profileSelected, l.profile
	l.mu.Unlock()
	if !selected || profile == nil || profile.ValidateForOriginalVM(vm) != nil || *ref != profile.Reference() {
		return nil, fmt.Errorf("original creation-bound portable profile was not read")
	}
	d := profile.Definition()
	if d.QEMU.BinarySHA256 != source.QEMUSHA256 || d.GuestKernelSHA256 != source.KernelBuildSHA256 || d.RuntimeContractVersion != vm.Spec.DSGABootstrap.RuntimeContractVersion {
		return nil, fmt.Errorf("original portable executable/kernel/runtime differs")
	}
	if err := verifyPortableQEMUArguments(cmd, d); err != nil {
		return nil, err
	}
	spec := initialBootCanonical(vm.Spec)
	v := portableBirthRecord{1, "original-portable-qemu-birth-v1", source.Identity, source.BirthClaim, initialBootSHA(initialBootCanonical(r.birth)), source.Owner, source.LeaseUID, source.HostBinding, source.HostOrigin, *ref, profile.Raw(), profile.ConfigMapResourceVersion(), vm.Generation, initialBootSHA(spec), source.CommandSHA256, source.LaunchNonce, source.QEMUDevice, source.QEMUInode, source.QEMUSHA256, source.KernelBuildSHA256, source.Identity.RunnerBootID}
	raw := initialBootCanonical(v)
	if err := portableWriteOnce(s, portableBirthFile, raw); err != nil {
		return nil, err
	}
	id, err := portableFileIdentity(s, portableBirthFile, raw)
	if err != nil {
		return nil, err
	}
	return &portableBirthEvidence{v, initialBootSHA(raw), id, profile}, nil
}
func (m *portableBirthEvidence) recheckLocked(s *lockedState, source initialBootSource) error {
	if m == nil || m.profile == nil || m.record.Profile.Validate() != nil || m.profile.Reference() != m.record.Profile || migrationprofile.ContentSHA256(m.record.DefinitionBytes) != m.record.Profile.SHA256 || source.MigrationProfileProtocolVersion != 1 || source.MigrationProfileSHA256 != m.record.Profile.SHA256 || source.MigrationProfileSourceSHA256 != m.rawSHA || m.record.ProtocolVersion != 1 || m.record.Scope != "original-portable-qemu-birth-v1" || m.record.Identity != source.Identity || m.record.BirthClaim != source.BirthClaim || m.record.Owner != source.Owner || m.record.LeaseUID != source.LeaseUID || m.record.HostBinding != source.HostBinding || m.record.HostOrigin != source.HostOrigin || m.record.CommandSHA256 != source.CommandSHA256 || m.record.LaunchNonce != source.LaunchNonce || m.record.QEMUDevice != source.QEMUDevice || m.record.QEMUInode != source.QEMUInode || m.record.QEMUSHA256 != source.QEMUSHA256 || m.record.KernelSHA256 != source.KernelBuildSHA256 || m.record.OriginalVMUUIDSeed != source.Identity.RunnerBootID || !bytes.Equal(m.record.DefinitionBytes, m.profile.Raw()) {
		return fmt.Errorf("original portable birth provenance differs")
	}
	raw := initialBootCanonical(m.record)
	if initialBootSHA(raw) != m.rawSHA {
		return ErrUnknown
	}
	id, err := portableFileIdentity(s, portableBirthFile, raw)
	if err != nil || id != m.file {
		return fmt.Errorf("original portable birth WAL changed: %v", err)
	}
	return nil
}
func (l *linuxInitialLifecycle) portableBirthGateLocked(s *lockedState) error {
	l.mu.Lock()
	source, m, model, p := l.source, l.portableBirth, l.portableModel, l.process
	l.mu.Unlock()
	if source == nil {
		return ErrUnknown
	}
	if source.MigrationProfileProtocolVersion == 0 {
		if m != nil {
			return ErrUnknown
		}
		return nil
	}
	if m == nil {
		return fmt.Errorf("original portable birth witness unavailable")
	}
	if err := m.recheckLocked(s, *source); err != nil {
		return err
	}
	if model == nil {
		return fmt.Errorf("original post-Start model readback unavailable")
	}
	return model.recheckLocked(s, *source, p)
}
