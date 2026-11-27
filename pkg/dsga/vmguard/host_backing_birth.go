//go:build linux

package vmguard

import (
	"context"
	"encoding/json"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"reflect"
	"time"
)

// 仅原出生持有的当前读回，既不是物理资格，也不能单独允许Start/Ready。
// normal与huge最大包按原Node一账分别报告；Guest Use仍沿原Placement.MemoryBytes。
type HostBackingBirthBudget struct {
	ProtocolVersion         uint32               `json:"protocol_version"`
	Identity                Identity             `json:"identity"`
	VMGeneration            int64                `json:"vm_generation"`
	FrozenVMSpecSHA256      string               `json:"frozen_vm_spec_sha256"`
	HostBinding             hostguard.Binding    `json:"host_binding"`
	HostOrigin              string               `json:"host_origin"`
	Owner                   journal.Owner        `json:"owner"`
	LeaseUID                string               `json:"lease_uid"`
	HostLedgerSequence      control.Uint64       `json:"host_ledger_sequence"`
	PlacementSHA256         string               `json:"placement_sha256"`
	RunnerNormalMemoryBytes uint64               `json:"runner_normal_memory_bytes"`
	Geometry                hostbacking.Geometry `json:"geometry"`
}

func (r *Runner) InspectHostBackingBirth(ctx context.Context) (HostBackingBirthBudget, error) {
	var none HostBackingBirthBudget
	if r == nil || r.store == nil || r.engine == nil || r.birth.InitialMode == nil {
		return none, fmt.Errorf("original low-base Runner birth required")
	}
	callCtx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	first, err := r.store.Load(callCtx)
	if err != nil {
		return none, err
	}
	vm := first.VirtualMachine()
	if vm.Spec.DSGABootstrap == nil || vm.Spec.DSGABootstrap.RuntimeContractVersion != vmv1.RuntimeContractHostHuge || vm.Generation <= 0 || first.State().Migration != nil || first.State().RuntimeBinding != nil {
		return none, fmt.Errorf("explicit pristine original Host Runtime2 required")
	}
	want, err := vm.Spec.DSGARuntimeHostMemoryBudget()
	if err != nil {
		return none, err
	}
	held, err := r.readInitialBootReservation(callCtx)
	if err != nil {
		return none, err
	}
	a := held.Placement.HostMemory
	if held.Host.ProtocolVersion != 12 || a == nil || a.Validate() != nil || a.Kind != hostguard.HostMemoryHugeFixed || uint64(a.FixedNormalBytes) != want.RunnerNormalMemoryBytes || uint64(a.MaximumVMBytes) != want.HugeMemoryBytes || len(a.HugePools) != 1 || uint64(a.HugePools[0].PageSizeBytes) != want.HugePageSizeBytes || uint64(a.HugePools[0].Bytes) != want.HugeMemoryBytes || held.Placement.MemoryBytes < r.birth.Identity.MinimumBytes || want.HugeMemoryBytes != uint64(r.birth.Identity.MaximumBytes) {
		return none, fmt.Errorf("original Node does not hold the complete frozen independent Host memory envelope")
	}
	geometry := hostbacking.Geometry{PageSizeBytes: want.HugePageSizeBytes, BaseBytes: uint64(r.birth.InitialMode.OriginalBaseBytes), MaximumBytes: want.HugeMemoryBytes, VirtioBlockBytes: uint64(r.birth.Identity.BlockBytes)}
	if err = geometry.Validate(); err != nil {
		return none, err
	}
	current, err := r.store.Load(callCtx)
	if err != nil {
		return none, err
	}
	last := current.VirtualMachine()
	if last.UID != vm.UID || last.Generation != vm.Generation || !reflect.DeepEqual(last.Spec, vm.Spec) || current.State().Owner != held.Owner || current.State().Migration != nil || current.State().RuntimeBinding != nil {
		return none, ErrUnknown
	}
	raw, err := json.Marshal(vm.Spec)
	if err != nil {
		return none, err
	}
	row, err := json.Marshal(held.Placement)
	if err != nil {
		return none, err
	}
	return HostBackingBirthBudget{ProtocolVersion: 1, Identity: r.birth.Identity, VMGeneration: vm.Generation, FrozenVMSpecSHA256: SourceDigest(raw), HostBinding: held.Host.Binding, HostOrigin: held.Host.Origin, Owner: held.Owner, LeaseUID: held.LeaseUID, HostLedgerSequence: held.Host.Sequence, PlacementSHA256: SourceDigest(row), RunnerNormalMemoryBytes: want.RunnerNormalMemoryBytes, Geometry: geometry}, nil
}
