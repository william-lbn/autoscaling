//go:build linux

package main

import (
	"context"
	"encoding/json"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"os/exec"
)

// 只给显式Runtime2准备原cmd，原RunQEMU仍唯一Start/Wait。Close只在该调用
// 返回后发生；没有普通页fallback、不改Host全局池，失败保持原Node最大持有。
// 这里不代替后续原initial source/平台独立计费/FD+VMA+kernel资格。
func prepareOriginalHostBacking(ctx context.Context, spec *vmv1.VirtualMachineSpec, runner *vmguard.Runner, managed *managedCPU, cmd *exec.Cmd) (func(), error) {
	noop := func() {}
	if spec == nil || spec.DSGABootstrap == nil || spec.DSGABootstrap.RuntimeContractVersion != vmv1.RuntimeContractHostHuge {
		return noop, nil
	}
	if runner == nil {
		return nil, fmt.Errorf("Runtime2 requires original managed Runner")
	}
	before, err := runner.InspectHostBackingBirth(ctx)
	if err != nil {
		return nil, err
	}
	if err = validateHostBackingLaunchSpec(spec, before); err != nil {
		return nil, err
	}
	backing, err := hostbacking.Create(before.Geometry)
	if err != nil {
		return nil, err
	}
	attachment, err := backing.Attach(cmd)
	if err != nil {
		_ = backing.Close()
		return nil, err
	}
	// fd/argv绑定后再次核同原VM与Node完整持有；新台账其他Pod的sequence前进
	// 不改变本原Placement，不把一次读回结果当成后续实际Start授权。
	after, err := runner.InspectHostBackingBirth(ctx)
	if err != nil {
		_ = backing.Close()
		return nil, fmt.Errorf("original Host birth recheck after descriptor preparation: %w", err)
	}
	if before.Identity != after.Identity || before.VMGeneration != after.VMGeneration || before.FrozenVMSpecSHA256 != after.FrozenVMSpecSHA256 || before.HostBinding != after.HostBinding || before.HostOrigin != after.HostOrigin || before.Owner != after.Owner || before.LeaseUID != after.LeaseUID || after.HostLedgerSequence < before.HostLedgerSequence || before.PlacementSHA256 != after.PlacementSHA256 || before.RunnerNormalMemoryBytes != after.RunnerNormalMemoryBytes || before.Geometry != after.Geometry {
		_ = backing.Close()
		return nil, fmt.Errorf("original Host birth changed across descriptor preparation")
	}
	if err = backing.VerifyAttachment(cmd, attachment); err != nil {
		_ = backing.Close()
		return nil, err
	}

	group, err := managed.originalHostBackingGroup()
	if err != nil {
		_ = backing.Close()
		return nil, err
	}
	if err = runner.BindOriginalHostBacking(ctx, cmd, backing, attachment, group); err != nil {
		_ = group.Close()
		_ = backing.Close()
		return nil, err
	}
	return func() { _ = group.Close(); _ = backing.Close() }, nil
}
func validateHostBackingLaunchSpec(spec *vmv1.VirtualMachineSpec, birth vmguard.HostBackingBirthBudget) error {
	raw, err := json.Marshal(spec)
	if err != nil {
		return err
	}
	if vmguard.SourceDigest(raw) != birth.FrozenVMSpecSHA256 {
		return fmt.Errorf("Runner launch specification differs from the frozen original VM")
	}
	supplied, err := spec.DSGARuntimeHostMemoryBudget()
	if err != nil || supplied.RunnerNormalMemoryBytes != birth.RunnerNormalMemoryBytes || supplied.HugePageSizeBytes != birth.Geometry.PageSizeBytes || supplied.HugeMemoryBytes != birth.Geometry.MaximumBytes {
		return fmt.Errorf("Runner launch memory differs from frozen original Host birth")
	}
	return nil
}
