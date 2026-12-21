package owner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"math"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/budgetclaims"
	"github.com/neondatabase/autoscaling/pkg/dsga/compute"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	apierrors "k8s.io/apimachinery/pkg/api/errors"
	"k8s.io/klog/v2"
)

// ErrServiceSafety表示保持原owner、预算和关闭WAL的安全等待。它不是排空、
// VM回收或NoEffect证明；源恢复也不能让Run自行重开门禁。
var ErrServiceSafety = errors.New("service safety retains original closed admission boundary")

// 仅固定阶段及既有安全叶；不打印原Error、请求、凭据或证明内容。
// 正常审计与尾部续租共用原分类，不包装、不替换调用方返回的错误。
func recordServiceSourceAuditError(stage string, err error) {
	if err == nil {
		return
	}
	klog.InfoS("DSGA service source audit stopped", "stage", stage, "error_type", fmt.Sprintf("%T", err), "error_leaf", serviceReopenErrorLeaf(err))
}

// 只记录原OR判定两项的实际布尔值；过期不冒认来源错误，Error正文不渲染。
func recordActiveSourceClosureAudit(sourceErr error, nativeExpired bool) {
	if sourceErr == nil && !nativeExpired {
		return
	}
	klog.InfoS("DSGA active service closure audit", "stage", "active_source", "source_error", sourceErr != nil, "native_expired", nativeExpired, "error_type", fmt.Sprintf("%T", sourceErr), "error_leaf", serviceReopenErrorLeaf(sourceErr))
}

type serviceSafety struct {
	claims *budgetclaims.Reader
	runner *vmguard.Reader
}

// inspectIdleService不写任何领域。Root原日志/硬约束、出生、资格和Runner
// 的任一读失败都不再视为“只停止建议仍服务”。只在无在途动作的永久预算
// 边界使用；不能把伸缩过程中的合法中间态误判为异常，或清旧SDK未知。
func (w *PGWorker) inspectIdleService(ctx context.Context, s *journal.Snapshot) (err error) {
	currentLeaseAudited := false
	// 后注册的原诊断先执行；续租自身记录固定stage，不误标为资源来源失败。
	defer func() {
		if err == nil && !currentLeaseAudited && ctx.Value(recoveryLeaseScopeKey{}) == nil {
			err = w.renewAuditedRecoveryLease(ctx, s)
			recordServiceSourceAuditError("idle_audit_renew", err)
		}
	}()
	stage := "resource_binding"
	defer func() {
		if _, lag := err.(*idlePGFenceNeeded); err != nil && !lag {
			w.recordIdleServiceDiagnostic(stage, err)
		}
	}()
	m := s.State()
	if w.resourceOwner == nil || m.ResourceIdentity == nil || !s.Dispatchable() {
		return fmt.Errorf("idle service lost original resource or VM binding")
	}
	facts, err := w.readIdleRoot(ctx, s)
	stage = facts.stage
	if err != nil {
		return err
	}
	view, process := facts.view, facts.process
	stage = "root_identity_floor"
	if view.Identity != *m.ResourceIdentity || view.Birth == nil || process != *view.Birth || view.IssuerFloorEpoch != w.session.Actor().Epoch {
		return fmt.Errorf("idle service changed original Root birth or floor")
	}
	stage = "root_aggregate"
	root, err := budget.RootAggregateFromView(view)
	if err != nil {
		return err
	}
	stage = "retained_root_bound"
	expected, guestMinimum, err := idleServiceBound(m)
	if err != nil || expected != root.Bound || view.Actual.GuestMemTotalBytes < guestMinimum {
		// Root自身“已确认”不表示仍被外层原预算覆盖。SourceID摘要
		// 包含原出生、Bootstrap和Held完整命令，不能只比较总字节。
		return fmt.Errorf("idle service Root constraint differs from original permanent budget")
	}
	var source *budget.QualificationSource
	if w.qualification != nil {
		source = w.qualification
	} else if m.InitialHeld != nil {
		stage = "initial_budget_model"
		i, err := m.InitialBudgetFor()
		if err != nil {
			return err
		}
		source = &i.Qualification
	}
	if m.InitialHeld != nil {
		stage = "initial_budget_model"
		i, err := m.InitialBudgetFor()
		if err != nil {
			return err
		}
		stage = "initial_budget_read"
		if _, err := w.safety.claims.ReadInitialBudget(ctx, s, i); err != nil {
			return err
		}
	} else {
		stage = "current_budget_read"
		if _, err := w.safety.claims.ReadCurrent(ctx, s); err != nil {
			return err
		}
	}
	// 没有可信资格的旧领域读者不补造资格；Root闭环仍有效，新的自动
	// 策略/预算也继续要求自己的完整来源。生产已配置资格则不得降级。
	if source == nil {
		if w.client.AdmissionPolicy() == control.AdmissionPolicyEnforcedBudget {
			return fmt.Errorf("enforced idle budget lacks its original qualification")
		}
		return nil
	}
	stage = "qualification_read"
	q, err := w.safety.claims.Qualification(ctx, *source)
	if err != nil {
		return err
	}
	stage = "bootstrap_encode"
	raw, err := json.Marshal(view.Bootstrap)
	if err != nil {
		return err
	}
	vm := s.VirtualMachine()
	stage = "qualified_root_runner"
	if q.Identity != view.Identity || vmguard.SourceDigest(raw) != q.RootBootstrapSHA256 || q.RunnerPodName != vm.Status.PodName || q.RunnerRestartCount != vm.Status.RestartCount || q.NodeName != vm.Status.Node {
		return fmt.Errorf("idle service qualification changed original Root or Runner")
	}
	stage = "runner_publication_read"
	birth, ref, published, err := w.safety.runner.Inspect(ctx, &q.RunnerBirth, w.session.Actor())
	if err != nil {
		return err
	}
	stage = "runner_identity_capacity"
	raw, err = json.Marshal(birth.Identity)
	if err != nil {
		return err
	}
	if ref != q.RunnerBirth || vmguard.SourceDigest(raw) != q.RunnerIdentitySHA256 || birth.Identity.RunnerPodUID != q.RunnerPodUID || birth.Identity.NodeUID != q.NodeUID || published.State.Pending != nil || published.Actual.ActualBytes != published.Actual.RequestedBytes || vm.Status.MemorySize == nil {
		return fmt.Errorf("idle service lacks original settled Runner capacity")
	}
	stage = "vm_capacity"
	actual, exact := vm.Status.MemorySize.AsInt64()
	if !exact || actual <= 0 || control.Uint64(actual) != published.Actual.ActualBytes {
		return fmt.Errorf("idle service VM status differs from original Runner actual")
	}
	if m.InitialHeld != nil {
		if last := published.State.Last; last != nil {
			// Initial可在原未发送取消后继续持有，但同数值或Last文字
			// 不是屏障。认证原不可变回执；未发送/在途仍保持关闭。
			stage = "runner_original_receipt"
			proof, err := w.safety.runner.ObserveAbortOriginal(ctx, last.Intent.Command, last.Intent.JournalSHA256, m.Owner)
			if err != nil {
				return err
			}
			stage = "runner_original_terminal"
			if !proof.Receipt.Complete() && !proof.Receipt.CancelledBeforeSend() {
				return vmguard.ErrUnknown
			}
		}
	} else {
		stage = "runner_current_budget"
		if _, err := w.safety.runner.CheckCurrentBudget(ctx, m); err != nil {
			// 早期恢复完成后旧预算保持，不能只认证Birth/当前数值而漏掉
			// 原完成回执或原取消尾UID。当前永久Through仍由Model严格核验，
			// 不将本次只读成功提升为Host释放或旧资源重放许可。
			return err
		}
	}
	enforced := w.client.AdmissionPolicy() == control.AdmissionPolicyEnforcedBudget
	// 已完成的恢复是历史证据，后继成功伸缩可以合法改变 PG 容量和门禁代次。
	// 有限租约也必须使用刚完整核验的当前永久预算和 fresh Shared，而不能把
	// 旧 ServiceLifecycle 的 reopen 请求当作当前 gate。显式恢复、在途动作及
	// 当前关闭仍走原 recovery scope，不借空闲审计 rearm、开放或清除未知。
	timedServing := !enforced && ctx.Value(recoveryLeaseScopeKey{}) == nil && m.Active == nil && m.ServiceClosure == nil && m.ServiceLifecycle != nil && m.ServiceLifecycle.SafetyStage == "serving"
	if enforced || timedServing {
		stage = "idle_pg_budget"
		shared, err := w.client.SharedCost(ctx)
		if err != nil {
			return err
		}
		// 已核实的空闲预算允许新 Owner 只接管写者身份。旧 floor 仅用于
		// 对照原持有的事实，绝不作为新 Begin 或容量变更的授权。
		pg := shared.Observed
		if enforced && pg.IssuerFloorEpoch < m.Owner.Epoch && pg.AdmissionOpen && m.Active == nil && m.ServiceClosure == nil &&
			(m.InitialAdmissionReady() || m.BudgetBoundary != nil && m.HighWater != nil && m.BudgetBoundary.ThroughKey == *m.HighWater) &&
			(pg.Operation == nil || pg.Operation.Phase != control.Preparing) && w.resourceOwner.client.Pending() == nil {
			if err := matchRetainedPGMemory(s, shared, root, pg.IssuerFloorEpoch, control.Uint64(actual), view.Actual.GuestMemTotalBytes); err != nil {
				return err
			}
			return &idlePGFenceNeeded{observed: pg}
		}
		if err := matchRetainedPGMemory(s, shared, root, m.Owner.Epoch, control.Uint64(actual), view.Actual.GuestMemTotalBytes); err != nil {
			return err
		}
		if enforced {
			return w.checkEnforcedObservation(ctx, s, shared.Observed)
		}
		stage = "idle_current_lease"
		currentLeaseAudited = true
		// 原有限期限必须仍 armed、未过期，Owner/VM RV 和 fresh PG 完整快照
		// 都须相同才可 CAS renew；不因历史恢复成功而复活过期租约。
		return w.renewCurrentServiceAudit(ctx, s, shared)
	}
	return nil
}

// 取永久头中已核验的原聚合来源及Guest最低保证，不从现有占用重算预算。
// 三种预算互斥由Model校验；旧分项预算无完整Root引用时明确拒绝自动维持。
func idleServiceBound(m journal.Model) (budget.Bound, control.Uint64, error) {
	if m.InitialHeld != nil {
		initial, err := m.InitialBudgetFor()
		return initial.PGAggregate.Bound, initial.GuestUsableMemoryBytes, err
	}
	if m.BudgetHeld != nil && m.BudgetHeld.Finalization.Observation != nil {
		var finalized budget.Finalized
		if json.Unmarshal(m.BudgetHeld.Finalization.Observation.Data, &finalized) == nil && finalized.Aggregate != nil {
			return *finalized.Aggregate, finalized.GuestUsableMemoryBytes, nil
		}
	}
	if m.CapacityHeld != nil {
		capacity, err := m.CurrentCapacity()
		if err == nil {
			return capacity.PGAggregate, capacity.GuestUsableMemoryBytes, nil
		}
	}
	return budget.Bound{}, 0, fmt.Errorf("idle service has no exact retained Root aggregate")
}

// 只有仍由原永久预算覆盖且无物理变更在途时，管理读超时才只暂停伸缩。
// 来源丢失、权限/协议变化、硬限漂移及不确定写入仍由原安全路径处理。
func (w *PGWorker) waitForBudgetRead(s *journal.Snapshot, err error) bool {
	if err == nil || w.client.AdmissionPolicy() != control.AdmissionPolicyEnforcedBudget {
		return false
	}
	m := s.State()
	if !s.Dispatchable() || m.Owner != w.session.Actor() || m.ServiceClosure != nil || m.PGInstance == nil || m.ResourceIdentity == nil || w.resourceOwner == nil || w.client.Pending() != nil || w.resourceOwner.client.Pending() != nil {
		return false
	}
	if _, _, heldErr := idleServiceBound(m); heldErr != nil {
		return false
	}
	open, closing := w.client.PendingAdmission()
	if open != nil || closing != nil || m.Active != nil && !w.beforeResourceDispatch(m) {
		return false
	}
	// 复合错误可能同时携带来源漂移；只接受单一、能识别的读失败。
	for err != nil {
		if _, joined := err.(interface{ Unwrap() []error }); joined {
			return false
		}
		switch e := err.(type) {
		case *compute.CallError:
			return e.Code == "transport_unconfirmed" || e.Code == "context_cancelled"
		case *resourceguard.ClientError:
			return e.Code == "transport_unconfirmed" || e.Code == "context_cancelled"
		case *apierrors.StatusError:
			return apierrors.IsTimeout(e) || apierrors.IsServerTimeout(e) || apierrors.IsServiceUnavailable(e) || apierrors.IsTooManyRequests(e)
		}
		if err == context.DeadlineExceeded || err == context.Canceled {
			return true
		}
		err = errors.Unwrap(err)
	}
	return false
}

// 本入口总在Run/Advance原串行goroutine内，并已执行Session.Check。网络不
// 持本地锁；首次命令必须由UID/RV写前CAS确认，随后发送同一SDK的关闭。
// 重建或丢回复只查询原命令。明确重放还须原派发owner与完整摘要均匹配，
// 不用“关闭幂等”作自动重发理由；旧命令可能仍在网络中，不能换代次覆盖。
func (w *PGWorker) advanceServiceSafety(ctx context.Context, replay string) (bool, pgexec.Progress, error) {
	return w.advanceServiceSafetySelected(ctx, replay, false)
}

// nativeExpired仅由原生期限观察已验证过期的串行入口传入；健康来源也只能
// 选择原关闭WAL，不能恢复期限、开放服务或继续任何原资源步骤。
func (w *PGWorker) advanceServiceSafetySelected(ctx context.Context, replay string, nativeExpired bool) (bool, pgexec.Progress, error) {
	s, err := w.session.store.Load(ctx)
	if err != nil {
		return true, pgexec.AwaitingFact, err
	}
	m := s.State()
	if m.Owner != w.session.Actor() {
		return true, pgexec.AwaitingFact, ErrLeadershipLost
	}
	if c := m.ServiceClosure; c != nil {
		if c.Reopen != nil {
			// 新开放/再关闭只能查自己的最新 WAL，不退回原关闭接口。
			// 普通轮询绝不重放 setter，原管理重放也不能借旧摘要越过它。
			if replay != "" {
				return true, pgexec.AwaitingFact, ErrServiceSafety
			}
			progress, err := w.advanceServiceReopen(ctx)
			return true, progress, err
		}
		if c.Rearm != nil && c.LatestRearm().Phase == journal.Unconfirmed && replay == "" {
			progress, err := w.advanceServiceRearm(ctx, c.LatestRearm().CommandSHA256, false)
			return true, progress, err
		}
		origin, _, _, digest := c.Selection()
		if replay != "" && (digest != replay || origin != m.Owner || !c.Pending()) {
			return true, pgexec.AwaitingFact, fmt.Errorf("service closure replay differs from original owner/command")
		}
		if !c.Pending() {
			if replay == "" && (c.ActualRecovery != nil || c.RetainedRecovery != nil) {
				// 普通循环只复核已保存的完整实际/原持有预算，不能
				// 自行开放、重选来源、退休原Unknown或释放预算。
				if err := w.inspectServiceRecovery(ctx, s); err != nil {
					return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
				}
				return true, pgexec.Reconciled, ErrServiceSafety
			}
			if replay == "" && c.PGRecovery != nil {
				// 普通轮询只复核已持久PG证明，原Active未知及关闭保持。
				_, err := w.executor.RecoverServicePG(ctx, s, digest, false)
				if err != nil {
					return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
				}
				if c.ResourceRecovery == nil && c.VMRecovery == nil {
					return true, pgexec.Reconciled, ErrServiceSafety
				}
			}
			if replay == "" && c.VMRecovery != nil && w.vm != nil {
				// 普通循环只观察已持久选择；不创建取消选择，不重发QMP。
				next, progress, err := w.vm.RecoverServiceVM(ctx, s, digest, false)
				if err != nil {
					return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
				}
				// 单域落账增加RV，后续领域必须使用本次真实最新快照。
				s = next
				c = s.State().ServiceClosure
				if c.ResourceRecovery == nil {
					return true, progress, ErrServiceSafety
				}
			}
			if replay == "" && c.ResourceRecovery != nil && w.resources != nil {
				// 只查已持久资源恢复，不在普通轮询中创建取消/重发Apply。
				_, progress, err := w.resources.RecoverServiceGuest(ctx, s, digest, false)
				return true, progress, errors.Join(ErrServiceSafety, err)
			}
			return true, pgexec.AwaitingFact, ErrServiceSafety
		}
		if n := c.Continuation; n != nil {
			// 普通轮询始终只查询最近选择；原始/前驱回执不能完成它。
			// 同owner明确重放也必须逐字使用WAL，不能重选revision。
			var fact control.AdmissionContinuationResponse
			if replay == "" {
				fact, err = w.client.AdmissionContinuationStatus(ctx, n.Request)
			} else {
				fact, err = w.client.ContinueAdmissionClosure(ctx, n.Request)
			}
			if err != nil {
				return w.recoverServiceClosureCapacity(ctx, m, err)
			}
			_, err = w.session.store.RecordServiceClosureContinuation(ctx, s, m.Owner, fact, replay == "")
			return true, pgexec.Recorded, err
		}
		if c.Original != nil {
			selection := control.AdmissionCloseRequest{ProtocolVersion: 1, Original: *c.Original, Close: c.Request}
			var fact control.AdmissionClosure
			if replay == "" {
				fact, err = w.client.AdmissionClosureStatus(ctx, selection)
			} else {
				fact, err = w.client.CloseAdmissionOriginal(ctx, selection)
			}
			if err != nil {
				return w.recoverServiceClosureCapacity(ctx, m, err)
			}
			if m.ClosureFormatVersion() == 18 {
				_, err = w.session.store.RecordCleanupServiceClosure(ctx, s, m.Owner, fact, replay == "")
			} else if m.ClosureFormatVersion() == 16 || m.ClosureFormatVersion() == 17 {
				_, err = w.session.store.RecordActiveServiceClosure(ctx, s, m.Owner, fact, replay == "")
			} else if c.OperationSHA256 != "" {
				_, err = w.session.store.RecordResumeServiceClosure(ctx, s, m.Owner, fact, replay == "")
			} else {
				_, err = w.session.store.RecordInitialServiceClosure(ctx, s, m.Owner, fact, replay == "")
			}
			return true, pgexec.Recorded, err
		}
		var fact control.AdmissionResponse
		if replay == "" {
			fact, err = w.client.AdmissionStatus(ctx, c.Request)
		} else {
			fact, err = w.client.SetAdmission(ctx, c.Request)
		}
		if err != nil || !fact.Confirms() {
			return w.recoverServiceClosureCapacity(ctx, m, err)
		}
		_, err = w.session.store.RecordServiceClosure(ctx, s, m.Owner, fact, replay == "")
		return true, pgexec.Recorded, err
	}
	if replay != "" {
		return true, pgexec.AwaitingFact, fmt.Errorf("service closure WAL is absent")
	}
	// 专用在途审计先于通用partial来源检查；缺配置/原永久头也不得降级。
	// 保留MAY/Unknown并停止续租，沿原Native hard expiry等待关闭/恢复。
	if w.pgInflightAuditSelected(s) && !nativeExpired {
		if err := w.inspectPGInflightService(ctx, s); err != nil {
			// 拒绝续租不撤销原PG同Key的只读结果消费；该窄入口不能Start/
			// POST/后继动作。本轮保持ErrSafety，Run不走通用第二次续租。
			latest, loadErr := w.session.store.Load(ctx)
			if loadErr != nil {
				return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err, loadErr)
			}
			progress, observeErr := w.executor.ObserveDispatchedInFlight(ctx, latest)
			return true, progress, errors.Join(ErrServiceSafety, err, observeErr)
		}
		return false, pgexec.Idle, nil
	}
	// 原实际容量Cleanup在首次完整预算之前也可能已写前持久；不能因没有
	// 永久头跳过其来源检查。边界从原Cleanup取，绝不补造Initial/Finalized。
	if w.safety == nil || m.InitialHeld == nil && m.BudgetHeld == nil && m.CapacityHeld == nil && (m.Active == nil || m.Active.Cleanup == nil) {
		return false, pgexec.Idle, nil
	}
	if m.Active != nil {
		if m.Active.Cleanup != nil {
			boundary, err := m.CleanupServiceForClosure()
			if err != nil {
				return false, pgexec.Idle, nil
			}
			if err := w.inspectCleanupService(ctx, s); err == nil && !nativeExpired {
				return false, pgexec.Idle, nil
			}
			return w.closeCleanupService(ctx, s, boundary)
		}
		// 仅在所有先前领域完整结算、最后开放前后的稳定边界复用
		// 完整预算审计。其他Resize中间态不能按旧永久预算误判来源漂移。
		original, err := m.ResumeAdmissionForClosure()
		if err != nil {
			f, plannedErr := m.PlannedResumeBudgetForClosure()
			if plannedErr != nil {
				generation, pendingErr := m.PendingFinalizationGenerationForClosure()
				if pendingErr != nil || w.finalize == nil {
					if w.qualification == nil {
						return false, pgexec.Idle, nil
					}
					if _, boundaryErr := m.ActiveAdmissionForClosure(); boundaryErr != nil {
						return false, pgexec.Idle, nil
					}
					sourceErr := w.inspectActiveService(ctx, s)
					if sourceErr == nil && !nativeExpired {
						return false, pgexec.Idle, nil
					}
					if !nativeExpired && w.waitForBudgetRead(s, sourceErr) {
						return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, sourceErr)
					}
					recordActiveSourceClosureAudit(sourceErr, nativeExpired)
					return w.closeActiveService(ctx, s)
				}
				if err := w.checkBeforeFinalizationLeaseAudit(ctx, s, nativeExpired); err == nil && !nativeExpired {
					return false, pgexec.Idle, nil
				} else {
					recordServiceSourceAuditError("before_finalization", err)
				}
				return w.closePlannedResumeService(ctx, s, generation)
			}
			if err := w.checkRetainedServiceLeaseAudit(ctx, s, nativeExpired); err == nil && !nativeExpired {
				return false, pgexec.Idle, nil
			}
			return w.closePlannedResumeService(ctx, s, f.Shared.Observed.CapacityGeneration)
		}
		if err := w.checkRetainedServiceLeaseAudit(ctx, s, nativeExpired); err == nil && !nativeExpired {
			return false, pgexec.Idle, nil
		}
		return w.closeOriginalService(ctx, s, original, true)
	}
	if h := m.InitialHeld; h != nil {
		if h.Admission == nil {
			return false, pgexec.Idle, nil
		}
		if h.Admission.Phase == journal.Unconfirmed && !m.InitialAdmissionReady() {
			return w.advanceInitialServiceSafety(ctx, s, nativeExpired)
		}
	}
	if pending, closing := w.client.PendingAdmission(); pending != nil || closing != nil || w.client.Pending() != nil {
		return true, pgexec.AwaitingFact, ErrServiceSafety
	}
	var idleRootFailure error
	if err := w.inspectIdleService(ctx, s); !nativeExpired {
		if lag, ok := err.(*idlePGFenceNeeded); ok {
			if fenceErr := w.fenceIdlePG(ctx, s, lag.observed); fenceErr != nil {
				return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, fenceErr)
			}
			// 再读完整 Guest/Runner/Host/PG 来源。Fence 本身从不发放预算。
			err = w.inspectIdleService(ctx, s)
		}
		if err == nil {
			return false, pgexec.Idle, nil
		}
		if w.waitForBudgetRead(s, err) {
			return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
		}
		idleRootFailure = err
	}
	// 来源不可用时仍能独立认证PG的同boot、floor和当前准入代次。只从
	// 永久预算取ID，不重新承诺/释放；代次耗尽或PG不可达保留安全等待，
	// 不能宣称已经关闭。外层WAL损坏不在此路径，仍须独立关闭协议。
	shared, err := w.client.SharedCost(ctx)
	if err != nil {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	pg := shared.Observed
	instance, epoch := w.Binding()
	budgetID, err := m.ServiceBudgetID()
	if err != nil || pg.Instance != instance || pg.IssuerFloorEpoch != epoch || pg.AdmissionRevision == control.Uint64(math.MaxUint64) {
		return true, pgexec.AwaitingFact, ErrServiceSafety
	}
	request := control.AdmissionRequest{ProtocolVersion: 1, Instance: instance, IssuerEpoch: epoch, Revision: pg.AdmissionRevision + 1, ExpectedCapacityGeneration: pg.CapacityGeneration, Open: false, BudgetCommitmentID: budgetID}
	// The closure CAS may complete well before its acknowledgement arrives.
	// Count that time even if the original request needed a read-back.
	closeStarted := time.Now()
	s, dispatch, err := w.session.store.StartServiceClosure(ctx, s, m.Owner, request)
	if err != nil {
		// 旧预算若缺新格式所需的原Runner来源，不能投影补造后升级。
		// 仍保留原owner与异常事实等待恢复，不将一次拒绝变成反复换主。
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	if report := w.rememberIdleRootRecovery(s.State(), idleRootFailure, closeStarted); report != nil {
		defer report()
	}
	fact, err := w.client.SetAdmission(ctx, dispatch.Request)
	if err != nil || !fact.Confirms() {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	_, err = w.session.store.RecordServiceClosure(ctx, s, m.Owner, fact, false)
	return true, pgexec.Recorded, err
}

// 原关闭可能在取SharedCost和setter之间撞上原PG提交。只在v17、当前
// 同一owner且容量严格前进时，continueServiceClosure才允许新选择并先写前
// CAS；同代次/网络未知原样等待，不自动重放原setter，也不等待被迫换owner。
// 单个原Resize最多前进一次，因此该自动恢复有界，不会无穷消耗revision。
func (w *PGWorker) recoverServiceClosureCapacity(ctx context.Context, m journal.Model, originalErr error) (bool, pgexec.Progress, error) {
	if m.ClosureFormatVersion() == 17 && m.ServiceClosure != nil && m.ServiceClosure.Pending() {
		origin, _, _, digest := m.ServiceClosure.Selection()
		if origin == m.Owner {
			progress, err := w.continueServiceClosure(ctx, digest)
			if err == nil {
				return true, progress, nil
			}
			originalErr = errors.Join(originalErr, err)
		}
	}
	return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, originalErr)
}

// Resume仍为空Planned时没有可供CloseAdmissionOriginal选择的原开放。
// 先原生fence封住旧owner，再在同boot/完整Finalize容量下选择真实关闭；
// UID/RV写前CAS固定完整Active及预算后才派发SetAdmission(false)。Resize
// SDK可能仅待已Completed原回执对账，保留它而不阻塞独立关闭；另一未知
// 准入则拒绝收养。任何失败不Finish、不改Planned、不释放或缩VM。
func (w *PGWorker) closePlannedResumeService(ctx context.Context, s *journal.Snapshot, generation control.Uint64) (bool, pgexec.Progress, error) {
	if pending, closing := w.client.PendingAdmission(); pending != nil || closing != nil {
		return true, pgexec.AwaitingFact, ErrServiceSafety
	}
	instance, epoch := w.Binding()
	fence, err := w.client.Fence(ctx, control.FenceRequest{ProtocolVersion: 1, Instance: instance, IssuerEpoch: epoch})
	if err != nil || fence.Disposition != control.Fenced {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	shared, err := w.client.SharedCost(ctx)
	if err != nil {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	pg := shared.Observed
	m := s.State()
	if m.Active == nil || pg.Instance != instance || pg.IssuerFloorEpoch != epoch || pg.CapacityGeneration != generation || pg.AdmissionRevision == control.Uint64(math.MaxUint64) {
		return true, pgexec.AwaitingFact, ErrServiceSafety
	}
	// 资源前驱已完成但Finalize尚未落账时，只引用原Active的目标承诺ID，
	// 不以当前永久头的旧ID冒充新容量已结算；Start会固定完整原Active。
	budgetID := m.Active.Request.BudgetCommitmentID
	request := control.AdmissionRequest{ProtocolVersion: 1, Instance: instance, IssuerEpoch: epoch, Revision: pg.AdmissionRevision + 1, ExpectedCapacityGeneration: generation, Open: false, BudgetCommitmentID: budgetID}
	s, dispatch, err := w.session.store.StartServiceClosure(ctx, s, w.session.Actor(), request)
	if err != nil {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	fact, err := w.client.SetAdmission(ctx, dispatch.Request)
	if err != nil || !fact.Confirms() {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	_, err = w.session.store.RecordServiceClosure(ctx, s, w.session.Actor(), fact, false)
	return true, pgexec.Recorded, err
}

// continueServiceClosure只由已认证的同一串行管理循环调用。先原生fence
// 当前owner，再观察全局准入revision，最后写前CAS并发出完整新关闭。
// fence不能证明已关闭，也不清旧未知；若旧关闭已应用则使用下一revision，
// 未投递则可复用其未消费revision。任何失败都保留原预算/旧工作，不自动
// 重开、释放或缩VM；再次接管必须选择最新摘要，不能从最初关闭跳跃。
// 已派发PG的容量在关闭前进一次时，当前同owner也可持久选择新关闭；严格
// 更高revision封住迟到旧关闭。该自动分支由原Resize有限容量集合约束。
func (w *PGWorker) continueServiceClosure(ctx context.Context, selector string) (pgexec.Progress, error) {
	s, err := w.session.store.Load(ctx)
	if err != nil {
		return pgexec.AwaitingFact, err
	}
	m := s.State()
	c := m.ServiceClosure
	if m.Owner != w.session.Actor() || c == nil || c.Reopen != nil || !c.Pending() {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	origin, _, previous, digest := c.Selection()
	instance, epoch := w.Binding()
	if selector != digest || m.Owner.Epoch < origin.Epoch || m.Owner.Epoch == origin.Epoch && m.Owner != origin || c.Request.Instance != instance {
		return pgexec.AwaitingFact, fmt.Errorf("service continuation requires exact latest closure and current owner")
	}
	// PG的fence与后续setter还会独立认证当前签名owner；此处先封住
	// 旧setter再读revision，避免“先观察，旧请求迟到后仍按旧值派发”。
	fence, err := w.client.Fence(ctx, control.FenceRequest{ProtocolVersion: 1, Instance: instance, IssuerEpoch: epoch})
	if err != nil || fence.Disposition != control.Fenced {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	shared, err := w.client.SharedCost(ctx)
	if err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	pg := shared.Observed
	allowed := pg.CapacityGeneration == c.Request.ExpectedCapacityGeneration
	if m.ClosureFormatVersion() == 17 {
		allowed = m.ActiveServiceCapacityAllowed(pg.CapacityGeneration) && pg.CapacityGeneration >= previous.ExpectedCapacityGeneration
	}
	if pg.Instance != instance || pg.IssuerFloorEpoch != epoch || !allowed || pg.AdmissionRevision == control.Uint64(math.MaxUint64) {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	request := control.AdmissionContinuationRequest{ProtocolVersion: 1, Original: c.ProtectedAdmission(), PreviousClose: previous, Close: c.Request}
	if m.ClosureFormatVersion() == 17 {
		request.ProtocolVersion = 2
		request.Close.ExpectedCapacityGeneration = pg.CapacityGeneration
	}
	if m.Owner == origin && (m.ClosureFormatVersion() != 17 || pg.CapacityGeneration <= previous.ExpectedCapacityGeneration || previous.Revision == control.Uint64(math.MaxUint64)) {
		return pgexec.AwaitingFact, ErrServiceSafety
	}
	// 原首次开放及关闭都未投递时，PG水位可能仍为0；新关闭必须
	// 至少覆盖最近已持久的关闭，不能退到1与最初开放共享revision。
	request.Close.IssuerEpoch, request.Close.Revision = epoch, max(pg.AdmissionRevision+1, previous.Revision)
	if m.Owner == origin {
		request.Close.Revision = max(request.Close.Revision, previous.Revision+1)
	}
	s, dispatch, err := w.session.store.StartServiceClosureContinuation(ctx, s, m.Owner, selector, request)
	if err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	fact, err := w.client.ContinueAdmissionClosure(ctx, dispatch.Request)
	if err != nil {
		return pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	_, err = w.session.store.RecordServiceClosureContinuation(ctx, s, m.Owner, fact, false)
	return pgexec.Recorded, err
}

// 首次开放可能已执行、未发送或仍在网络中。先复核完整原预算；来源异常
// 时写独立关闭WAL，再关闭同boot/容量/预算下所有更低revision，保留原开放
// Unconfirmed。此处不调用原开放Status来清本地栅栏，也不以NotFound重发。
// 网络期间无本地锁，失租取消通过Session ctx及SDK凭据检查逐次传播。
func (w *PGWorker) advanceInitialServiceSafety(ctx context.Context, s *journal.Snapshot, nativeExpired bool) (bool, pgexec.Progress, error) {
	m := s.State()
	if w.initial == nil {
		return true, pgexec.AwaitingFact, ErrServiceSafety
	}
	stage, auditErr := w.initial.CheckRetainedSource(ctx, s)
	if auditErr == nil && !nativeExpired {
		return false, pgexec.Idle, nil
	}
	// 关闭成功后最终错误可能为空。保存本轮首次准入复核的失败阶段，
	// 不参与空闲服务恢复选择，也不改变原命令的关闭决策。
	if auditErr == nil && nativeExpired {
		stage, auditErr = "initial_native_expired", errNativeAdmissionExpired
	}
	if auditErr != nil && w.initialServiceDiagnostic == nil {
		status, part := idleRootResponseContext(auditErr)
		w.initialServiceDiagnostic = &IdleServiceDiagnostic{stage: stage, kind: idleServiceFailureType(auditErr), httpStatus: status, responsePart: part}
	}
	var command budget.InitialAdmissionCommand
	if json.Unmarshal(m.InitialHeld.Admission.Command, &command) != nil {
		return true, pgexec.AwaitingFact, ErrServiceSafety
	}
	original := command.Request
	return w.closeOriginalService(ctx, s, original, false)
}

// 首次与最终开放共享同一原生关闭协议，但写入各自严格的外层WAL。
// resume只在完整Finalized已持有时为true，不借当前PG状态拼造预算。
// 已确认的Resize SDK pending可能仅待原终态对账；关闭可走独立观察池，
// 不清该未知。首次规则仍拒绝任何Resize pending，保持原兼容边界。
func (w *PGWorker) closeOriginalService(ctx context.Context, s *journal.Snapshot, original control.AdmissionRequest, resume bool) (bool, pgexec.Progress, error) {
	m := s.State()
	pending, closing := w.client.PendingAdmission()
	if closing != nil || pending != nil && *pending != original || !resume && w.client.Pending() != nil {
		return true, pgexec.AwaitingFact, ErrServiceSafety
	}
	instance, epoch := w.Binding()
	// 来源可能在observe到达PG前就失败；新owner也必须独立取得原生
	// fence，不能靠Root可达性决定是否封住旧owner的迟到开放。
	fence, err := w.client.Fence(ctx, control.FenceRequest{ProtocolVersion: 1, Instance: instance, IssuerEpoch: epoch})
	if err != nil || fence.Disposition != control.Fenced {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	shared, err := w.client.SharedCost(ctx)
	if err != nil {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	pg := shared.Observed
	// 初次开放只允许原容量，跨容量/boot必须走独立生命周期协议。
	// max后先核溢出再加一；未投递的原revision也必须被关闭水位覆盖。
	revision := max(pg.AdmissionRevision, original.Revision)
	if pg.Instance != instance || pg.IssuerFloorEpoch != epoch || pg.CapacityGeneration != original.ExpectedCapacityGeneration || revision == control.Uint64(math.MaxUint64) {
		return true, pgexec.AwaitingFact, ErrServiceSafety
	}
	closeRequest := original
	closeRequest.Open, closeRequest.IssuerEpoch, closeRequest.Revision = false, epoch, revision+1
	selection := control.AdmissionCloseRequest{ProtocolVersion: 1, Original: original, Close: closeRequest}
	var dispatch *journal.ServiceClosure
	if resume {
		s, dispatch, err = w.session.store.StartResumeServiceClosure(ctx, s, m.Owner, selection)
	} else {
		s, dispatch, err = w.session.store.StartInitialServiceClosure(ctx, s, m.Owner, selection)
	}
	if err != nil {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	selection.Original, selection.Close = *dispatch.Original, dispatch.Request
	fact, err := w.client.CloseAdmissionOriginal(ctx, selection)
	if err != nil {
		return true, pgexec.AwaitingFact, errors.Join(ErrServiceSafety, err)
	}
	if resume {
		_, err = w.session.store.RecordResumeServiceClosure(ctx, s, m.Owner, fact, false)
	} else {
		_, err = w.session.store.RecordInitialServiceClosure(ctx, s, m.Owner, fact, false)
	}
	return true, pgexec.Recorded, err
}
