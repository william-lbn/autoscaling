package journal

import (
	"context"
	"encoding/json"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
)

// Store只固定真实来源/CRD UID与原VM UID/RV CAS。它不认证CRD自报内容，
// 原Owner必须用可信客户端GET实际不可变CRD、原Lease和完整native来源。
func (s *Store) BeginMigration(ctx context.Context, snapshot *Snapshot, actor Owner, request vmv1.DSGAMigrationRequest, crd vmv1.DSGAObjectReference, source MigrationSource) (*Snapshot, Disposition, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, Stale, err
	}
	// 原请求已接受后先恢复同UID完整WAL。源QEMU可能已经退出、spec新目标
	// 可能排队；不能要求新的live source来查询旧事实，也不授新目标或新floor。
	if snapshot.model.Migration != nil {
		next, disposition, err := snapshot.model.BeginMigration(actor, request, crd, source)
		if err != nil {
			return nil, disposition, err
		}
		result, err := s.apply(ctx, snapshot, next)
		return result, disposition, err
	}
	vm := snapshot.VirtualMachine()
	if vm.Status.Phase != vmv1.VmRunning || vm.Status.PodName != source.RunnerPod.Name || vm.Status.Node != source.Node.Name {
		return nil, Conflict, fmt.Errorf("new migration source differs from actual original running VM/Pod/Node")
	}

	raw, err := json.Marshal(vm.Spec)
	maximum, committed, cpuErr := vm.Spec.DSGARuntimeCPUBudget()
	if cpuErr != nil || source.CPU.TargetMillicores != uint32(vm.Spec.Guest.CPUs.Use) || source.CPU.MaximumMillicores != maximum || source.CPU.CommittedMillicores != committed {
		return nil, Conflict, fmt.Errorf("migration source differs from original frozen CPU envelope and current Guest goal")
	}
	if err != nil || vm.DeletionTimestamp != nil || vm.Generation != source.VMGeneration || rawDigest(raw) != source.FrozenVMSpecSHA256 || vm.Spec.DSGABootstrap == nil || !vm.Spec.DSGABootstrap.Ready || vm.Spec.DSGABootstrap.RuntimeContractVersion != source.RuntimeContractVersion || vm.Spec.DSGABootstrap.ComputeInstanceID != request.ComputeInstanceID {
		return nil, Conflict, fmt.Errorf("migration source differs from actual same original VM generation/frozen profile")
	}
	next, disposition, err := snapshot.model.BeginMigration(actor, request, crd, source)
	if err != nil {
		return nil, disposition, err
	}
	result, err := s.apply(ctx, snapshot, next)
	return result, disposition, err
}
func (s *Store) PlanMigrationTarget(ctx context.Context, snapshot *Snapshot, actor Owner, uid string, intent MigrationTargetIntent) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	next, err := snapshot.model.PlanMigrationTarget(actor, uid, intent)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}
func (s *Store) BindMigrationTarget(ctx context.Context, snapshot *Snapshot, actor Owner, uid string, target MigrationTarget) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	next, err := snapshot.model.BindMigrationTarget(actor, uid, target)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}
func (s *Store) BeginMigrationNoResume(ctx context.Context, snapshot *Snapshot, actor Owner, uid string) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	next, err := snapshot.model.BeginMigrationNoResume(actor, uid)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}
func (s *Store) RecordMigrationSourceRouteClosed(ctx context.Context, snapshot *Snapshot, actor Owner, uid, hash string) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	next, err := snapshot.model.RecordMigrationSourceRouteClosed(actor, uid, hash)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}
func (s *Store) SealMigrationSourceExit(ctx context.Context, snapshot *Snapshot, actor Owner, uid string, exit MigrationSourceExit) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	next, err := snapshot.model.SealMigrationSourceExit(actor, uid, exit)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}
func (s *Store) AuthorizeMigrationTarget(ctx context.Context, snapshot *Snapshot, actor Owner, uid string) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	next, err := snapshot.model.AuthorizeMigrationTarget(actor, uid)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}
func (s *Store) BindMigrationRuntime(ctx context.Context, snapshot *Snapshot, actor Owner, uid string, binding RuntimeBinding) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	next, err := snapshot.model.BindMigrationRuntime(actor, uid, binding)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}
func (s *Store) CompleteMigration(ctx context.Context, snapshot *Snapshot, actor Owner, uid, targetRouteSHA, wholeSourceRetirementSHA string) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	next, err := snapshot.model.CompleteMigration(actor, uid, targetRouteSHA, wholeSourceRetirementSHA)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}

func (s *Store) BindMigrationTargetHold(ctx context.Context, snapshot *Snapshot, actor Owner, uid string, hold MigrationTargetHold) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	next, err := snapshot.model.BindMigrationTargetHold(actor, uid, hold)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}
