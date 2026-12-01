//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"os/exec"
)

const hostBackingLaunchFile = "host-backing-origin-launch.json"

type hostBackingLaunchRecord struct {
	ProtocolVersion uint32                  `json:"protocol_version"`
	Scope           string                  `json:"scope"`
	Budget          HostBackingBirthBudget  `json:"budget"`
	Placement       hostguard.Placement     `json:"placement"`
	FrozenVMSpec    vmv1.VirtualMachineSpec `json:"frozen_vm_spec"`
	Attachment      hostbacking.Attachment  `json:"attachment"`
	LaunchNonce     string                  `json:"launch_nonce"`
	CgroupDevice    uint64                  `json:"cgroup_device"`
	CgroupInode     uint64                  `json:"cgroup_inode"`
}

func (r *Runner) initialCommandArgv(cmd *exec.Cmd, id Identity, base control.Uint64) (string, error) {
	l, ok := r.initial.(*linuxInitialLifecycle)
	if !ok || l == nil {
		return initialBootArgv(cmd, id, base)
	}
	l.mu.Lock()
	h := l.hostBacking
	l.mu.Unlock()
	if h == nil {
		return initialBootArgv(cmd, id, base)
	}
	if h.owner != l || h.command != cmd || h.budget.Identity != id || h.budget.Geometry.BaseBytes != uint64(base) {
		return "", fmt.Errorf("original Host backing launch selection differs")
	}
	if err := h.backing.VerifyAttachment(cmd, h.attachment); err != nil {
		return "", err
	}
	return cmd.Path, nil
}
func (r *Runner) freezeHostBackingLaunchLocked(ctx context.Context, s *lockedState, vm *vmv1.VirtualMachine, cmd *exec.Cmd, launch processLaunch, held initialBootReservation, plan resourceguard.RuntimeBootRequirements) (string, error) {
	if vm == nil || vm.Spec.DSGABootstrap == nil {
		return "", fmt.Errorf("original runtime selection missing")
	}
	version := vm.Spec.DSGABootstrap.RuntimeContractVersion
	l, ok := r.initial.(*linuxInitialLifecycle)
	if version != vmv1.RuntimeContractHostHuge {
		if ok && l != nil {
			l.mu.Lock()
			h := l.hostBacking
			l.mu.Unlock()
			if h != nil {
				return "", fmt.Errorf("historical runtime cannot adopt Host Source3")
			}
		}
		return "", nil
	}
	if !ok || l == nil || plan.ProtocolVersion() != 3 || plan.MemoryOriginProtocolVersion() != 3 || plan.KernelPreparationProtocolVersion() != 2 || plan.InitialWALFamily() != "initial8-kernel-prep-userns-v2" {
		return "", fmt.Errorf("explicit original Runtime2 and complete Host Source3 plan required")
	}
	if err := l.verifyHostBackingLaunch(ctx, cmd); err != nil {
		return "", err
	}
	l.mu.Lock()
	h := l.hostBacking
	l.mu.Unlock()
	if h == nil {
		return "", fmt.Errorf("real original Host backing source missing")
	}
	now, err := r.InspectHostBackingBirth(ctx)
	if err != nil {
		return "", err
	}
	if now.PlacementSHA256 != initialBootSHA(initialBootCanonical(held.Placement)) || now.Owner != held.Owner || now.LeaseUID != held.LeaseUID || now.FrozenVMSpecSHA256 != initialBootSHA(initialBootCanonical(vm.Spec)) || h.attachment.CommandSHA256 != launch.CommandSHA256 {
		return "", fmt.Errorf("frozen Host source changed across original Start selection")
	}
	v := hostBackingLaunchRecord{1, "original-host-backing-pre-start-source-v1", now, held.Placement, vm.Spec, h.attachment, launch.Nonce, h.groupDevice, h.groupInode}
	raw := initialBootCanonical(v)
	if err = hostBackingWriteOnce(s, hostBackingLaunchFile, raw); err != nil {
		return "", err
	}
	file, err := hostBackingFileIdentity(s, hostBackingLaunchFile, raw)
	if err != nil {
		return "", err
	}
	h.launch = &v
	h.launchFile = file
	h.launchSHA = initialBootSHA(raw)
	return h.launchSHA, nil
}
func initialGeometryForSource(source initialBootSource, in memoryGeometryInputs) (originalMemoryGeometry, error) {
	if source.ProtocolVersion == 3 && digestValid(source.HostBackingLaunchSHA256) {
		return decodeOriginalMemoryGeometryWithBaseBackend(source.Identity, source.OriginalBase, in, "dsga-host-base")
	}
	if source.ProtocolVersion != 2 || source.HostBackingLaunchSHA256 != "" {
		return originalMemoryGeometry{}, fmt.Errorf("unknown original memory source selection")
	}
	return decodeOriginalMemoryGeometry(source.Identity, source.OriginalBase, in)
}
func (h *hostBackingLaunch) recheckLaunchLocked(s *lockedState, source initialBootSource) error {
	if h == nil || h.launch == nil || h.launchSHA != source.HostBackingLaunchSHA256 || source.ProtocolVersion != 3 || h.launch.LaunchNonce != source.LaunchNonce || h.launch.Attachment.CommandSHA256 != source.CommandSHA256 || h.launch.Budget.Identity != source.Identity {
		return fmt.Errorf("original opaque Host launch source missing")
	}
	raw := initialBootCanonical(*h.launch)
	if initialBootSHA(raw) != h.launchSHA {
		return fmt.Errorf("original Host launch bytes changed")
	}
	actual, err := hostBackingReadFile(s, hostBackingLaunchFile)
	if err != nil || !bytes.Equal(actual, raw) {
		return fmt.Errorf("original Host launch WAL changed: %v", err)
	}
	id, err := hostBackingFileIdentity(s, hostBackingLaunchFile, raw)
	if err != nil || id != h.launchFile {
		return fmt.Errorf("original Host launch inode changed: %v", err)
	}
	return nil
}
