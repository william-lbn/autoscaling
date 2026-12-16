package owner

import (
	"context"
	"errors"
	"fmt"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
)

// reopenService 由受信管理端在 Run 原串行 goroutine 中显式选择。原
// 关闭/预算/首次未知均留在同一 WAL，不接受调用方制造的新原生命令。
// 先审 Root/出生/完整预算/资格/Runner，再固定当前有效原生期限；取得
// UID/RV 写前确认后必须再次审计，不能把第一次通过当成发送时的许可。
// 本入口只完成新原生开放，业务解锁仍须独立后继完成及生命周期归档。
func (w *PGWorker) reopenService(ctx context.Context, selector string) (pgexec.Progress, error) {
	return w.reopenServiceSelected(ctx, ctx, selector, nil)
}

func (w *PGWorker) reopenServiceSelected(ctx, completionCtx context.Context, selector string, attempt *idleRecoveryAttempt) (progress pgexec.Progress, resultErr error) {
	stage, started := "load", time.Now()
	defer func() {
		if attempt != nil {
			attempt.reopenStage = serviceReopenDiagnosticStage(stage)
		}
		recordServiceReopenCheck(stage, started, resultErr)
	}()
	s, err := w.session.store.Load(ctx)
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	stage = "selection"
	m := s.State()
	c := m.ServiceClosure
	if m.Owner != w.session.Actor() || c == nil || c.Reopen != nil || c.Pending() || !w.reopenSourcesAvailable() {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	_, _, _, selected := c.Selection()
	if selector != selected {
		return pgexec.AwaitingFact, fmt.Errorf("reopen requires latest complete closure selector")
	}
	stage = "finalization"
	if attempt != nil {
		// This automatic path has no Active operation to finalize.
		if !w.idleSelectionCurrent(attempt.selection, s) {
			return pgexec.AwaitingFact, ErrServiceSafety
		}
	} else {
		s, err = w.ensureServiceFinalization(ctx, s, selector)
		if err != nil {
			return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
		}
	}
	stage = "stable_model"
	if stableErr := s.State().CheckStableServiceRecovery(); stableErr != nil {
		recordServiceReopenCheck(stage, started, stableErr)
		// 保留稳定预算验证的实际原因。
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, stableErr)
	}
	m = s.State()
	stage = "source_audit"
	auditCtx := ctx
	if attempt != nil {
		auditCtx = context.WithValue(ctx, idleRecoveryAuditKey{}, attempt)
	}
	if err := w.inspectServiceRecovery(auditCtx, s); err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	stage = "native_observe"
	before, err := w.observeServiceAdmission(ctx)
	if err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	stage = "runtime_selection"
	if attempt != nil && !w.confirmIdleRuntime(ctx, attempt.selection) {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	stage = "snapshot_check"
	if err := w.checkReopenSnapshot(ctx, s); err != nil {
		return pgexec.AwaitingFact, err
	}
	stage = "store_start"
	if attempt != nil && (ctx.Err() != nil || !w.idleSelectionCurrent(attempt.selection, s)) {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	if attempt != nil {
		attempt.intentStarted = time.Now()
	}
	s, _, err = w.session.store.StartServiceReopenObserved(ctx, s, m.Owner, selector, before)
	if err != nil {
		// 即使服务端已写入而回复丢失，这里也没有派发票据。原 WAL
		// 只能查询，或由原 owner 持完整摘要显式重放；不重选 revision。
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	if attempt != nil {
		attempt.intentConfirmed = time.Now()
	}
	stage = "send"
	return w.sendServiceReopen(completionCtx, s)
}

func (w *PGWorker) reopenSourcesAvailable() bool {
	return w.safety != nil && w.safety.claims != nil && w.safety.runner != nil
}

// 稳定资源恢复比普通空闲服务多一项原PG终态对账。先审完整来源，再以
// 当前owner隔离并只读核验原终态，最后由调用方检查相同UID/RV。这个顺序
// 不修改原Unknown；15先保存独立结算，18先复核三类原取消预算。16/17
// 资源在途仍不得借当前容量绕过原账本；18也不能复写原Cleanup。
func (w *PGWorker) inspectServiceRecovery(ctx context.Context, s *journal.Snapshot) (err error) {
	started := time.Now()
	defer func() {
		if err != nil {
			recordServiceReopenCheck("audit_source", started, err)
			return
		}
		err = w.renewAuditedRecoveryLease(ctx, s)
		recordServiceReopenCheck("audit_renew", started, err)
	}()
	m := s.State()
	if m.ServiceClosure != nil && m.ServiceClosure.RetainedRecovery != nil {
		if w.admission == nil {
			return ErrServiceSafety
		}
		// 原PG/Guest/VM从未派发，不制造原Key终态或清SDK栅栏。
		// 完整旧预算/Root/Runner与原关闭锚仍须每轮重新认证。
		if err := w.admission.CheckServiceRetained(ctx, s); err != nil {
			return err
		}
		return w.inspectCleanupQualification(ctx, s)
	}
	if m.ServiceClosure != nil && m.ServiceClosure.ActualRecovery != nil {
		if w.admission == nil {
			return ErrServiceSafety
		}
		// SDK重建先用独立完整预算对账原PG，原缓存淘汰不能再把恢复
		// 卡回原Unknown；随后仍重新认证所有当前资源及准确WAL门禁。
		checkStarted := time.Now()
		if err := recordServiceReopenCheck("actual_pg_reconcile", checkStarted, w.executor.ReconcileServiceRecovery(ctx)); err != nil {
			return err
		}
		checkStarted = time.Now()
		if err := recordServiceReopenCheck("actual_budget", checkStarted, w.admission.CheckServiceActual(ctx, s)); err != nil {
			return err
		}
		checkStarted = time.Now()
		return recordServiceReopenCheck("actual_qualification", checkStarted, w.inspectCleanupQualification(ctx, s))
	}
	if m.ServiceClosure != nil && m.ServiceClosure.CleanupRecovery != nil {
		if w.admission == nil {
			return ErrServiceSafety
		}
		if err := w.admission.CheckCleanupServiceRecovery(ctx, s); err != nil {
			return err
		}
		if err := w.inspectCleanupQualification(ctx, s); err != nil {
			return err
		}
	} else if m.ServiceClosure != nil && m.ServiceClosure.Finalization != nil {
		if w.finalize == nil {
			return ErrServiceSafety
		}
		if err := w.finalize.CheckServiceFinalization(ctx, s); err != nil {
			return err
		}
	} else if m.Active != nil {
		// 13/14 的资源与 Finalize 已完成，但原 Resume 仍保留在 Active。
		// 此时没有空闲关闭水位，不能走 ReadCurrent/CheckCurrentBudget；
		// 专用完整原步骤审计仍严格拒绝资源未知、取消或其他关闭类别。
		if w.admission == nil {
			return ErrServiceSafety
		}
		checkStarted := time.Now()
		if err := recordServiceReopenCheck("committed_source", checkStarted, w.admission.CheckCommittedServiceRecovery(ctx, s)); err != nil {
			return err
		}
		if err := w.inspectCleanupQualification(ctx, s); err != nil {
			return err
		}
	} else if err := w.inspectIdleService(ctx, s); err != nil {
		return err
	}
	if s.State().Active != nil {
		if err := w.executor.ReconcileServiceRecovery(ctx); err != nil {
			return err
		}
	}
	return nil
}

// 明确恢复管理先补独立领域证据；普通Run不自动创建新选择。17先隔离/
// 对账PG，再对账Guest；15/18分别固定完整结算/取消预算。单领域证明不
// 授予开放，原Active/预算不改写，未选择rearm/reopen时才可新增Proof。
// CAS丢回复停止本次管理，重读后再次显式恢复沿用已保存Proof和原selector。
func (w *PGWorker) ensureServiceFinalization(ctx context.Context, s *journal.Snapshot, selector string) (*journal.Snapshot, error) {
	m := s.State()
	if m.ServiceClosure != nil && (m.ServiceClosure.ActualRecovery != nil || m.ServiceClosure.RetainedRecovery != nil) {
		return s, nil
	}
	if m.ServiceClosure != nil && m.ServiceClosure.Reason == "active_source_unconfirmed" {
		if _, err := m.RetainedServiceSource(); err == nil {
			// 最早期操作不要求不存在的新Prepare/Host；沿用真实原预算。
			// Completed Prepare另须Scheduler已落账的完整Node屏障；
			// 任何其它资源派发仍拒绝，不能按当前数值降级或补Host成功。
			if w.admission == nil {
				return nil, ErrServiceSafety
			}
			if err := w.inspectCleanupQualification(ctx, s); err != nil {
				return nil, err
			}
			if err := w.admission.RecoverServiceRetained(ctx, s, selector); err != nil {
				return nil, err
			}
			return w.session.store.Load(ctx)
		}
	}
	if m.ServiceClosure != nil && m.ServiceClosure.Reason == "active_pg_source_unconfirmed" && m.ServiceClosure.PGRecovery == nil && m.ServiceClosure.PGRejection == nil {
		// 先隔离/核验原PG，不能让Root部分效果遮住原PG查询。独立证明
		// 不改外层Unknown；其余资源和完整实际预算仍须后继分别闭合。
		var err error
		s, err = w.executor.RecoverServiceRejection(ctx, s, selector)
		if err == nil {
			s, err = w.executor.RecoverServicePG(ctx, s, selector, true)
		}
		if err != nil {
			return nil, err
		}
		m = s.State()
	}
	if m.ServiceClosure != nil && (m.ServiceClosure.Reason == "active_source_unconfirmed" || m.ServiceClosure.Reason == "active_pg_source_unconfirmed") && w.vm != nil {
		// 独立对账原Runner，不把Guest/PG的成功补成VM完成。取消授权
		// 只写入独立选择，最终Runner在自己的原flock内裁决未发送屏障。
		var err error
		s, _, err = w.vm.RecoverServiceVM(ctx, s, selector, true)
		if err != nil {
			return nil, err
		}
		m = s.State()
	}
	if m.ServiceClosure != nil && (m.ServiceClosure.Reason == "active_source_unconfirmed" || m.ServiceClosure.Reason == "active_pg_source_unconfirmed") && w.resources != nil {
		var err error
		s, _, err = w.resources.RecoverServiceGuest(ctx, s, selector, true)
		if err != nil {
			return nil, err
		}
		m = s.State()
	}
	if m.ServiceClosure != nil && (m.ServiceClosure.Reason == "active_source_unconfirmed" || m.ServiceClosure.Reason == "active_pg_source_unconfirmed") {
		if w.admission == nil {
			return nil, ErrServiceSafety
		}
		if err := w.inspectCleanupQualification(ctx, s); err != nil {
			return nil, err
		}
		if err := w.admission.RecoverServiceActual(ctx, s, selector); err != nil {
			return nil, err
		}
		return w.session.store.Load(ctx)
	}
	if m.ServiceClosure != nil && m.ServiceClosure.Reason == "cleanup_source_unconfirmed" && m.ServiceClosure.PGRejection == nil {
		var err error
		s, err = w.executor.RecoverServiceRejection(ctx, s, selector)
		if err != nil {
			return nil, err
		}
		m = s.State()
	}
	if m.ServiceClosure != nil && m.ServiceClosure.Reason == "cleanup_source_unconfirmed" && m.ServiceClosure.CleanupRecovery == nil {
		if w.admission == nil {
			return nil, ErrServiceSafety
		}
		if err := w.inspectCleanupQualification(ctx, s); err != nil {
			return nil, err
		}
		if err := w.admission.RecoverServiceCleanup(ctx, s, selector); err != nil {
			return nil, err
		}
		return w.session.store.Load(ctx)
	}
	if m.ServiceClosure == nil || m.ServiceClosure.Reason != "finalize_source_unconfirmed" || m.ServiceClosure.Finalization != nil {
		return s, nil
	}
	if w.finalize == nil {
		return nil, ErrServiceSafety
	}
	if _, err := w.finalize.RecoverServiceFinalization(ctx, s, selector); err != nil {
		return nil, err
	}
	return w.session.store.Load(ctx)
}

// 不持本地锁跨网络。当前 Session 及相同 VM UID/RV 是每次外部发送/落账
// 的最后本地屏障；Store 的 checked/apply 和原生签名 floor 继续独立认证。
// 不同 RV 即使只变了看似无关的字段，也不能沿用本次已审来源快照。
func (w *PGWorker) checkReopenSnapshot(ctx context.Context, s *journal.Snapshot) error {
	if err := w.session.Check(ctx); err != nil {
		return err
	}
	current, err := w.session.store.Load(ctx)
	if err != nil {
		return err
	}
	if current.ResourceVersion() != s.ResourceVersion() || current.State().Owner != w.session.Actor() || !current.Dispatchable() {
		return ErrServiceSafety
	}
	return nil
}

// 仅贯穿同一 Owner 的单次自动恢复。普通轮询和显式重放均没有此值。
type idleReopenCompletionKey struct{}

func (w *PGWorker) idleCompletionCurrent(ctx context.Context, until time.Time) bool {
	if deadline, ok := ctx.Deadline(); ok && deadline.Before(until) {
		until = deadline
	}
	return ctx.Err() == nil && w.session.Context().Err() == nil && time.Now().Before(until)
}

// auditServiceReopen 同时检查完整原预算来源和当前 PG 期限/容量/floor。
// 只接受原关闭或本次原开放两个准确边界；后者允许原 owner 幂等重放
// 已应用但丢回复的同一请求。当前较新 open 不能完成或授权旧请求。
// setter 确认成功后必须看到本次 open；普通错误仍可能尚未执行，因此
// requireOpen=false 时保留原关闭边界，不把未找到补成 NoEffect。
func (w *PGWorker) auditServiceReopen(ctx context.Context, s *journal.Snapshot, requireOpen bool) error {
	_, err := w.auditServiceReopenCurrent(ctx, s, requireOpen)
	return err
}

func (w *PGWorker) auditServiceReopenCurrent(ctx context.Context, s *journal.Snapshot, requireOpen bool) (control.ServiceAdmission, error) {
	m := s.State()
	if m.Owner != w.session.Actor() || m.ServiceClosure == nil || m.ServiceClosure.Reopen == nil || !w.reopenSourcesAvailable() {
		return control.ServiceAdmission{}, ErrServiceSafety
	}
	r := m.ServiceClosure.Reopen
	if r.Closing != nil || m.CheckStableServiceRecovery() != nil {
		return control.ServiceAdmission{}, ErrServiceSafety
	}
	if err := w.inspectServiceRecovery(ctx, s); err != nil {
		return control.ServiceAdmission{}, errors.Join(ErrServiceSafety, err)
	}
	b, err := w.observeServiceAdmission(ctx)
	if err != nil {
		return control.ServiceAdmission{}, errors.Join(ErrServiceSafety, err)
	}
	q, pg := r.Request, b.Snapshot()
	opened := pg.AdmissionOpen && pg.AdmissionRevision == q.Revision
	closed := !pg.AdmissionOpen && pg.AdmissionRevision == r.Before.Snapshot().AdmissionRevision
	if !b.ValidRead(q.Instance, m.Owner.Epoch, false) || !b.AtLeast(r.Before) || pg.CapacityGeneration != q.ExpectedCapacityGeneration || !opened && (!closed || requireOpen) {
		return control.ServiceAdmission{}, ErrServiceSafety
	}
	// ConfigMap 变更不必改变 VM RV。自动开放在 setter 前、setter 后和归档前
	// 各直读一次原策略，保留最后的 Session 与 VM RV 屏障。此处已有持久意图，
	// 不能恢复首次 GET 重试资格；写后失配由原调用方按同一开放执行保护关闭。
	choice, automatic := ctx.Value(idleReopenCompletionKey{}).(idleRootRecovery)
	if automatic {
		policy, ok := w.currentIdleRecoveryPolicy()
		if !ok || policy != choice.policy || m.Owner != choice.owner || r.Origin != choice.owner ||
			m.ServiceClosure.CommandSHA256 != choice.selector || q.Instance != choice.instance ||
			!w.idleCompletionCurrent(ctx, choice.completionDeadline) || !w.confirmIdleRuntime(ctx, &choice) {
			return control.ServiceAdmission{}, ErrServiceSafety
		}
	}
	if err := w.checkReopenSnapshot(ctx, s); err != nil {
		return b, err
	}
	if automatic && !w.idleCompletionCurrent(ctx, choice.completionDeadline) {
		return control.ServiceAdmission{}, ErrServiceSafety
	}
	return b, nil
}

func (w *PGWorker) sendServiceReopen(ctx context.Context, s *journal.Snapshot) (pgexec.Progress, error) {
	r := s.State().ServiceClosure.Reopen
	if r.Origin != w.session.Actor() || r.Phase != journal.Unconfirmed || r.Closing != nil {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	if err := w.auditServiceReopen(ctx, s, false); err != nil {
		return pgexec.AwaitingFact, err
	}
	fact, sendErr := w.client.SetAdmission(ctx, r.Request)
	noteRecoveryOpenReply(ctx, fact, sendErr)
	// 发送失败也可能已执行。来源复核必须发生在错误分支之前；若原
	// 来源已坏，则先写独立关闭再派发，保留原开放 Phase/回执及所有
	// 旧未知，不将网络错误改成失败终态。取消/失租时不能另起脱离
	// Session 的后台重试；原 PG 自有期限负责独立有界失联关闭。
	if auditErr := w.auditServiceReopen(ctx, s, sendErr == nil && fact.Confirms()); auditErr != nil {
		progress, closeErr := w.closeServiceReopen(ctx, r.CommandSHA256, false)
		return progress, errors.Join(ErrServiceSafety, sendErr, auditErr, closeErr)
	}
	if sendErr != nil || !fact.Confirms() {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, sendErr)
	}
	_, err := w.session.store.RecordServiceReopen(ctx, s, w.session.Actor(), fact, false)
	return pgexec.Recorded, err
}

func (w *PGWorker) replayServiceReopen(ctx context.Context, selector string) (pgexec.Progress, error) {
	s, err := w.session.store.Load(ctx)
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	m := s.State()
	if m.Owner != w.session.Actor() || m.ServiceClosure == nil || m.ServiceClosure.Reopen == nil || m.ServiceClosure.Reopen.CommandSHA256 != selector {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	return w.sendServiceReopen(ctx, s)
}

func (w *PGWorker) observeServiceReopen(ctx context.Context, selector string) (pgexec.Progress, error) {
	s, err := w.session.store.Load(ctx)
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	c := s.State().ServiceClosure
	if c == nil || c.Reopen == nil {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	r := c.Reopen
	selected := r.CommandSHA256
	if r.Closing != nil {
		_, _, _, selected = r.Closing.Close.Selection()
	}
	if r.Rearm != nil {
		selected = r.Rearm.CommandSHA256
	}
	if selector != selected {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	return w.advanceServiceReopen(ctx)
}

// closeServiceReopen 不依赖已损坏的预算来源，不续租。先 fence 封住旧
// owner，再观察准确原 boot/floor/容量，UID/RV 确认后才发送独立关闭。
// continuation 仅供明确更高 owner 选择最近关闭，普通错误不消耗新
// revision。原开放即使未知也逐字保留；关门不证明排空或资源释放。
func (w *PGWorker) closeServiceReopen(ctx context.Context, selector string, continuation bool) (pgexec.Progress, error) {
	s, err := w.session.store.Load(ctx)
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	m := s.State()
	if m.Owner != w.session.Actor() || m.ServiceClosure == nil || m.ServiceClosure.Reopen == nil {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	r := m.ServiceClosure.Reopen
	if continuation {
		if r.Closing == nil || !r.Closing.Close.Pending() {
			return pgexec.AwaitingFact, ErrServiceSafety
		}
		origin, _, _, selected := r.Closing.Close.Selection()
		if selector != selected || m.Owner.Epoch <= origin.Epoch {
			return pgexec.AwaitingFact, ErrServiceSafety
		}
	} else if r.Closing != nil || selector != r.CommandSHA256 {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	instance, epoch := w.Binding()
	fence, err := w.client.Fence(ctx, control.FenceRequest{ProtocolVersion: 1, Instance: instance, IssuerEpoch: epoch})
	if err != nil || fence.Disposition != control.Fenced {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	before, err := w.observeServiceAdmission(ctx)
	if err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	if err := w.checkReopenSnapshot(ctx, s); err != nil {
		return pgexec.AwaitingFact, err
	}
	if continuation {
		s, _, err = w.session.store.ContinueServiceReopenClosureObserved(ctx, s, m.Owner, selector, before)
	} else {
		s, _, err = w.session.store.StartServiceReopenClosureObserved(ctx, s, m.Owner, selector, before)
	}
	if err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	return w.sendServiceReopenClosure(ctx, s)
}

func (w *PGWorker) sendServiceReopenClosure(ctx context.Context, s *journal.Snapshot) (pgexec.Progress, error) {
	m := s.State()
	r := m.ServiceClosure.Reopen
	c := r.Closing.Close
	origin, _, _, _ := c.Selection()
	if origin != w.session.Actor() || !c.Pending() {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	if err := w.checkReopenSnapshot(ctx, s); err != nil {
		return pgexec.AwaitingFact, err
	}
	if n := c.Continuation; n != nil {
		fact, err := w.client.ContinueAdmissionClosure(ctx, n.Request)
		if err != nil {
			return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
		}
		if err := w.checkReopenSnapshot(ctx, s); err != nil {
			return pgexec.AwaitingFact, err
		}
		_, err = w.session.store.RecordServiceReopenContinuation(ctx, s, m.Owner, fact, false)
		return pgexec.Recorded, err
	}
	fact, err := w.client.CloseAdmissionOriginal(ctx, control.AdmissionCloseRequest{ProtocolVersion: 1, Original: r.Request, Close: c.Request})
	if err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	if err := w.checkReopenSnapshot(ctx, s); err != nil {
		return pgexec.AwaitingFact, err
	}
	_, err = w.session.store.RecordServiceReopenClosure(ctx, s, m.Owner, fact, false)
	return pgexec.Recorded, err
}

func (w *PGWorker) replayServiceReopenClosure(ctx context.Context, selector string) (pgexec.Progress, error) {
	s, err := w.session.store.Load(ctx)
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	m := s.State()
	if m.Owner != w.session.Actor() || m.ServiceClosure == nil || m.ServiceClosure.Reopen == nil || m.ServiceClosure.Reopen.Closing == nil {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	_, _, _, selected := m.ServiceClosure.Reopen.Closing.Close.Selection()
	if selector != selected {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	return w.sendServiceReopenClosure(ctx, s)
}
