//go:build linux

package vmguard

import (
	"context"
	"encoding/json"
	"errors"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"reflect"
)

// 调用者已持原processGuard和原WAL flock，且刚完成两次原authority读取。
// 除stop外没有cont/重试迁移/启动目标/容量释放；failed的暂停不是迁移完成。
func (r *Runner) stopFailedMigrationLocked(ctx context.Context, l *linuxInitialLifecycle, src initialBootSource, p *initialBootProcess, s *lockedState, rec *record, recordRaw []byte, op journal.MigrationOperation, c *qmpConnection, migrated json.RawMessage) error {
	if !migrationFailedOrCancelled(migrated) {
		return ErrUnknown
	}
	if err := p.checkPeer(c, src); err != nil {
		return err
	}
	ioctx := withInitialQMPIO(ctx, l.q)
	status, err := initialQMPCommand(ioctx, l.q, c, "query-status", nil)
	if err != nil {
		return err
	}
	status, err = canonicalMigrationResult(status)
	if err != nil {
		return err
	}
	running, err := migrationStopRunState(status)
	if err != nil {
		return err
	}
	entries, err := initialBootRead(s)
	if err != nil || len(entries) != len(initialBootStages) {
		return errors.Join(err, ErrUnknown)
	}
	sourceRaw, err := json.Marshal(op.Source)
	if err != nil {
		return err
	}
	selection := migrationSourceStopSelection{Identity: r.birth.Identity, BirthClaim: r.engine.binding, StateClaim: r.birth.StateClaim, Migration: op.Migration, AcceptedSourceSHA256: SourceDigest(sourceRaw), NoResumeSequence: op.SourceNoResumeIntentSequence, RouteClosureSHA256: op.SourceRouteClosureSHA256, Floor: rec.Floor, LeaseUID: rec.LeaseUID, RecordSequence: rec.Sequence, RecordSHA256: SourceDigest(recordRaw), InitialCompleteSHA256: SourceDigest(initialBootCanonical(entries[len(entries)-1])), CommandSHA256: src.CommandSHA256, LaunchNonce: src.LaunchNonce, ContainerID: src.ContainerID, QEMUPID: uint32(p.pid), QEMUStartTicks: p.start}
	if err = selection.validate(); err != nil {
		return err
	}
	if err = persistMigrationSourceStopIntentLocked(s, selection, migrated, status); err != nil {
		return err
	}
	after, handled, err := r.migrationSourceAuthority(ctx, rec)
	if err != nil || !handled || !reflect.DeepEqual(after, op) {
		return errors.Join(err, ErrUnknown)
	}
	if err = p.checkPeer(c, src); err != nil {
		return err
	}
	// 已明确paused时只观察，不重发一个结果未知的旧stop；若仍running，则原
	// durable关闭选择只对同pidfd进程发幂等stop，不复用它做任何资源或目标动作。
	if running {
		if _, err = initialQMPCommand(ioctx, l.q, c, "stop", nil); err != nil {
			return err
		}
	}
	readback, err := initialQMPCommand(ioctx, l.q, c, "query-status", nil)
	if err != nil {
		return err
	}
	state, running, err := migrationQMPStatus(readback)
	if err != nil || state != "paused" || running {
		return errors.Join(err, ErrUnknown)
	}
	if err = p.checkPeer(c, src); err != nil {
		return err
	}
	return ErrMigrationSourceStopped
}

// 与生产stop共用原flock内的唯一写前入口。任何旧绑定失配均不覆盖原意图；
// 同原选择仅确认原完整字节的耐久性，不能换PID、floor或迁移ID继续执行。
func persistMigrationSourceStopIntentLocked(s *lockedState, selection migrationSourceStopSelection, migrated, status json.RawMessage) error {
	if s == nil || s.dir == nil || s.lock == nil {
		return ErrUnknown
	}
	next := migrationSourceStopIntent{ProtocolVersion: 1, Scope: "original-no-resume-migration-source-stop-v1", Selection: selection, MigrationStatus: migrated, RunStatus: status}
	if err := next.validate(); err != nil {
		return err
	}
	old, err := s.readProcessFile(migrationStopIntentFile)
	if err != nil {
		return err
	}
	if old != nil {
		var previous migrationSourceStopIntent
		if json.Unmarshal(old, &previous) != nil || previous.Selection != selection {
			return ErrUnknown
		}
		return s.writeOnce(migrationStopIntentFile, old)
	}
	body, err := json.Marshal(next)
	if err != nil {
		return err
	}
	return s.writeOnce(migrationStopIntentFile, body)
}
