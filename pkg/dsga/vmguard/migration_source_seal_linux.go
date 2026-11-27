//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"reflect"
	"time"
)

// 仅已接受的原迁移进入此分支。原WAL/Lease/Birth/Node持有未知一律阻止动作；
// source退出不是新CPU/内存授权，因此不绕入被NoResume关闭的普通CPU入口。
func (r *Runner) migrationSourceAuthority(ctx context.Context, rec *record) (journal.MigrationOperation, bool, error) {
	var none journal.MigrationOperation
	first, err := r.readLease(ctx)
	if err != nil {
		return none, false, err
	}
	snap, err := r.store.Load(ctx)
	if err != nil {
		return none, false, err
	}
	m, vm := snap.State(), snap.VirtualMachine()
	op := m.Migration
	if op == nil || op.Source.RunnerPod.UID != r.birth.Identity.RunnerPodUID || op.SourceNoResumeIntentSequence == 0 {
		return none, false, nil
	}
	if op.SourceExit != nil {
		return none, true, ErrStopped
	}
	if op.Target == nil || op.TargetHold == nil || op.SourceRouteClosureSHA256 == "" || op.TargetMayHaveRunSequence != 0 || m.Active != nil || vm.DeletionTimestamp != nil || vm.Status.PodName != r.pod || vm.Status.Node != r.node || vm.Status.RestartCount != 0 || op.Source.Birth.Name != r.engine.binding.Name || op.Source.Birth.UID != r.engine.binding.UID || op.Source.Node.UID != r.birth.Identity.NodeUID || op.Source.CPU.Identity.RunnerBootID != r.birth.Identity.RunnerBootID || op.Source.CPU.QEMUPID == 0 || op.Source.CPU.QEMUStartTicks == 0 {
		return none, true, fmt.Errorf("source quit lacks frozen target/route/original execution")
	}
	frozen, encodeErr := json.Marshal(vm.Spec)
	if encodeErr != nil || vm.Generation != op.Source.VMGeneration || SourceDigest(frozen) != op.Source.FrozenVMSpecSHA256 || vm.Spec.DSGABootstrap == nil || vm.Spec.DSGABootstrap.RuntimeContractVersion != op.Source.RuntimeContractVersion {
		return none, true, ErrUnknown
	}
	if rec != nil && (rec.Identity != r.birth.Identity || rec.BindingClaim != r.engine.binding || rec.Pending != nil || (rec.Floor.Epoch > m.Owner.Epoch || rec.Floor.Epoch == m.Owner.Epoch && rec.Floor != m.Owner) || rec.LeaseUID != string(first.UID)) {
		return none, true, ErrUnknown
	}
	if *first.Spec.HolderIdentity != m.Owner.HolderID {
		return none, true, ErrUnknown
	}
	born, err := readClaim(ctx, r.core, r.store.Binding(), r.engine.binding, bindingKind, true)
	if err != nil {
		return none, true, err
	}
	var original Birth
	if json.Unmarshal([]byte(born.Data[ClaimKey]), &original) != nil || !sameBirth(original, r.birth) {
		return none, true, ErrUnknown
	}
	pod, err := r.core.Pods(vm.Namespace).Get(ctx, r.pod, metav1.GetOptions{})
	if err != nil {
		return none, true, err
	}
	if err = originalPod(pod, r.store.Binding(), r.pod, r.birth.Identity.RunnerPodUID, r.node); err != nil {
		return none, true, err
	}
	node, err := r.core.Nodes().Get(ctx, r.node, metav1.GetOptions{})
	if err != nil {
		return none, true, err
	}
	if string(node.UID) != r.birth.Identity.NodeUID {
		return none, true, ErrUnknown
	}
	slot, exact := vm.Spec.Guest.MemorySlotSize.AsInt64()
	use := uint64(vm.Spec.Guest.MemorySlots.Use)
	if !exact || slot <= 0 || use == 0 || use > uint64(9223372036854775807)/uint64(slot) {
		return none, true, ErrUnknown
	}
	if err = hostguard.InspectInitialVM(node, r.store.Binding(), r.pod, r.birth.Identity.RunnerPodUID, control.Uint64(use*uint64(slot))); err != nil {
		return none, true, err
	}
	if _, err = hostguard.PodMemoryFloor(node, pod); err != nil {
		return none, true, err
	}
	readyClosed := false
	for _, condition := range pod.Status.Conditions {
		if condition.Type == core.PodReady {
			if readyClosed || condition.Status != core.ConditionFalse {
				return none, true, ErrUnknown
			}
			readyClosed = true
		}
	}
	if !readyClosed {
		return none, true, fmt.Errorf("original source Pod readiness is not yet closed")
	}
	fact, err := hostguard.InspectCPUCommitment(node, r.store.Binding(), r.pod, r.birth.Identity.RunnerPodUID, op.Source.CPU.MaximumMillicores, op.Source.CPU.CommittedMillicores)
	if err != nil || fact.LedgerOrigin != op.Source.HostOrigin {
		return none, true, errors.Join(err, ErrUnknown)
	}
	last, err := r.readLease(ctx)
	if err != nil {
		return none, true, err
	}
	if first.UID != last.UID || *last.Spec.HolderIdentity != m.Owner.HolderID {
		return none, true, ErrUnknown
	}
	return *op, true, nil
}
func (r *Runner) advanceMigrationSource(ctx context.Context) (bool, error) {
	if r == nil || r.store == nil || r.engine == nil {
		return false, nil
	}
	ctx, cancel := context.WithTimeout(ctx, 8*time.Second)
	defer cancel()
	selected, handled, err := r.migrationSourceAuthority(ctx, nil)
	if err != nil || !handled {
		return handled, err
	}
	l, ok := r.initial.(*linuxInitialLifecycle)
	if !ok || l == nil {
		return true, errInitialBootUnavailable
	}
	l.processGuard.RLock()
	defer l.processGuard.RUnlock()
	src, p, err := l.sourceAndProcessLocked()
	if err != nil {
		return true, err
	}
	if uint32(p.pid) != selected.Source.CPU.QEMUPID || p.start != selected.Source.CPU.QEMUStartTicks {
		return true, ErrUnknown
	}
	s, err := lockOriginalMigrationObservation(ctx, r.engine.dir)
	if err != nil {
		return true, err
	}
	defer s.close()
	if err = l.gateLocked(s); err != nil {
		return true, err
	}
	rec, recordRaw, err := migrationObservationRecord(s)
	if err != nil {
		return true, err
	}
	current, handled, err := r.migrationSourceAuthority(ctx, rec)
	if err != nil || !handled || !reflect.DeepEqual(selected, current) {
		return true, errors.Join(err, ErrUnknown)
	}
	entries, err := initialBootRead(s)
	if err != nil || len(entries) != len(initialBootStages) {
		return true, errors.Join(err, ErrUnknown)
	}
	sourceRaw, err := json.Marshal(selected.Source)
	if err != nil {
		return true, err
	}
	sourceSHA := SourceDigest(sourceRaw)
	initialSHA := SourceDigest(initialBootCanonical(entries[len(entries)-1]))
	old, err := s.readProcessFile(migrationQuitIntentFile)
	if err != nil {
		return true, err
	}
	var intent MigrationSourceQuitIntent
	if old != nil {
		if json.Unmarshal(old, &intent) != nil || intent.Identity != r.birth.Identity || intent.Migration != selected.Migration || intent.NoResumeSequence != selected.SourceNoResumeIntentSequence || intent.RecordSHA256 != SourceDigest(recordRaw) || intent.BirthClaim != r.engine.binding || intent.StateClaim != r.birth.StateClaim || intent.Owner != rec.Floor || intent.LeaseUID != rec.LeaseUID || intent.SourceRouteClosureSHA256 != selected.SourceRouteClosureSHA256 || intent.AcceptedSourceSHA256 != sourceSHA || intent.InitialCompleteSHA256 != initialSHA || intent.LaunchNonce != src.LaunchNonce || intent.CommandSHA256 != src.CommandSHA256 || intent.ContainerID != src.ContainerID || intent.QEMUPID != uint32(p.pid) || intent.QEMUStartTicks != p.start {
			return true, ErrUnknown
		}
		// 仅原同Runner尚存活实例的同字节恢复；先重新fsync原完整意图，绝不清未知。
		if err = s.writeOnce(migrationQuitIntentFile, old); err != nil {
			return true, err
		}
	}
	c, err := l.q.connect(ctx)
	if err != nil {
		return true, err
	}
	defer c.close()
	if err = p.checkPeer(c, src); err != nil {
		return true, err
	}
	ioctx := withInitialQMPIO(ctx, l.q)
	migrated, err := initialQMPCommand(ioctx, l.q, c, "query-migrate", nil)
	if err != nil {
		return true, err
	}
	migrated, err = canonicalMigrationResult(migrated)
	if err == nil && migrationFailedOrCancelled(migrated) {
		return true, r.stopFailedMigrationLocked(ctx, l, src, p, s, rec, recordRaw, current, c, migrated)
	}
	if err != nil || migrationCompletedResult(migrated) != nil {
		return true, errors.Join(err, ErrUnknown)
	}
	status, err := initialQMPCommand(ioctx, l.q, c, "query-status", nil)
	if err != nil {
		return true, err
	}
	status, err = canonicalMigrationResult(status)
	if err != nil || migrationPostMigrateResult(status) != nil {
		return true, errors.Join(err, ErrUnknown)
	}
	if old == nil {
		raw, err := s.readProcessFile("process-launch.json")
		if err != nil {
			return true, err
		}
		var launch processLaunch
		if json.Unmarshal(raw, &launch) != nil || launch.Identity != r.birth.Identity || launch.BirthClaim != r.engine.binding || launch.CommandSHA256 != src.CommandSHA256 || launch.Nonce != src.LaunchNonce || launch.ContainerID != src.ContainerID {
			return true, ErrUnknown
		}
		intent = MigrationSourceQuitIntent{ProtocolVersion: 1, Identity: r.birth.Identity, BirthClaim: r.engine.binding, StateClaim: r.birth.StateClaim, Migration: selected.Migration, Owner: rec.Floor, LeaseUID: rec.LeaseUID, NoResumeSequence: selected.SourceNoResumeIntentSequence, SourceRouteClosureSHA256: selected.SourceRouteClosureSHA256, AcceptedSourceSHA256: sourceSHA, LaunchNonce: launch.Nonce, CommandSHA256: launch.CommandSHA256, ContainerID: launch.ContainerID, QEMUPID: uint32(p.pid), QEMUStartTicks: p.start, RecordSequence: rec.Sequence, RecordSHA256: SourceDigest(recordRaw), InitialCompleteSHA256: initialSHA, MigrationCompleted: migrated, SourcePostMigrate: status}
		if err = intent.Validate(); err != nil {
			return true, err
		}
		raw, err = json.Marshal(intent)
		if err != nil {
			return true, err
		}
		if err = s.writeOnce(migrationQuitIntentFile, raw); err != nil {
			return true, err
		}
	}
	after, handled, err := r.migrationSourceAuthority(ctx, rec)
	if err != nil || !handled || !reflect.DeepEqual(current, after) {
		return true, errors.Join(err, ErrUnknown)
	}
	if err = p.checkPeer(c, src); err != nil {
		return true, err
	}
	// 唯一会发送的原生动作是quit。回复丢失/断线都不是退出，更不是NoEffect；
	// 原RunQEMU仍独占Wait，finishProcess随后发布同launch的不可变封存证据。
	_, err = initialQMPCommand(ioctx, l.q, c, "quit", nil)
	return true, err
}
func (r *Runner) publishMigrationSourceSeal(ctx context.Context, exited ProcessExit) error {
	s, err := lockOriginalMigrationObservation(ctx, r.engine.dir)
	if err != nil {
		return err
	}
	raw, err := s.readProcessFile(migrationQuitIntentFile)
	s.close()
	if err != nil || raw == nil {
		return err
	}
	var intent MigrationSourceQuitIntent
	if json.Unmarshal(raw, &intent) != nil {
		return ErrUnknown
	}
	exitCM, err := r.core.ConfigMaps(r.store.Binding().Namespace).Get(ctx, ExitClaimName(r.store.Binding(), r.birth), metav1.GetOptions{})
	if err != nil {
		return err
	}
	actual, err := InspectProcessExit(exitCM, r.store.Binding(), r.birth, r.engine.binding)
	if err != nil || actual != exited {
		return errors.Join(err, ErrUnknown)
	}
	seal := MigrationSourceSeal{ProtocolVersion: 1, Intent: intent, Exit: exited, ExitClaim: budget.ObjectRef{Name: exitCM.Name, UID: string(exitCM.UID)}}
	if err = seal.Validate(); err != nil {
		return err
	}
	payload, err := json.Marshal(seal)
	if err != nil {
		return err
	}
	expected := newClaim(r.store.Binding(), MigrationSourceSealName(r.store.Binding(), r.birth, intent.Migration), migrationSourceSealKind, true, payload)
	_, createErr := r.core.ConfigMaps(expected.Namespace).Create(ctx, expected, metav1.CreateOptions{})
	got, err := ReadMigrationSourceSeal(ctx, r.core, r.store.Binding(), r.birth, r.engine.binding, intent.Migration)
	if err != nil {
		return errors.Join(createErr, err)
	}
	encoded, _ := json.Marshal(got)
	if !bytes.Equal(encoded, payload) {
		return ErrUnknown
	}
	return nil
}
