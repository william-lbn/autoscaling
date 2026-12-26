package owner

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
)

var ErrControlUnavailable = errors.New("coordination owner or loop unavailable; inspect original journal")

// CoordinationResult是一次管理选择的执行/接受结果，不是整个resize已完成。
// State取调用后的原VM持久日志；没有PG/Guest/VM/Host回执时不补造终态。
// 客户端丢回复必须先读此日志，尤其不能因HTTP错误重新生成Begin身份。
type CoordinationResult struct {
	Prewarm          *control.PrewarmCheckpoint   `json:"prewarm,omitempty"`
	PrewarmPlan      *control.PrewarmProviderPlan `json:"prewarm_provider_plan,omitempty"`
	MigrationSource  *MigrationSourcePreflight    `json:"migration_source,omitempty"`
	RuntimeSelection *runtimeselection.Status     `json:"runtime_selection,omitempty"`
	ProtocolVersion  uint32                       `json:"protocol_version"`
	Instance         control.CoordinationBinding  `json:"instance"`
	OwnerEpoch       control.Uint64               `json:"owner_epoch"`
	Progress         pgexec.Progress              `json:"progress"`
	Disposition      journal.Disposition          `json:"disposition,omitempty"`
	State            *journal.Model               `json:"state,omitempty"`
	// 资源状态/来源摘要只用于选择原Root持有；实际修复仍由Root在
	// 文件锁内重新认证floor/出生/原日志和逐维单调条件。Evidence不证明
	// GuestReady、完整预算、VM或Host完成，不改变外层业务步骤。
	ResourceState    *resourceguard.View     `json:"resource_state,omitempty"`
	HeldSourceSHA256 string                  `json:"held_source_sha256,omitempty"`
	ResourceEvidence *resourceguard.Evidence `json:"resource_evidence,omitempty"`
	// 只证明原 C3 Root metadata；外层 Cleanup/CapacityHeld 和准入仍独立。
	CacheMetadataEvidence *resourceguard.NormalQuotaEvidence `json:"cache_metadata_evidence,omitempty"`
	SuspensionDrain       *control.PreparedResponse          `json:"suspension_drain,omitempty"`
}

type controlCall struct {
	ctx     context.Context
	command control.CoordinationCommand
	result  chan controlReply
}

// 管理读取和正式伸缩共用同一取消边界，HTTP 调用者或 Owner 任一退出即停止。
func (call controlCall) context(ownerCtx context.Context) (context.Context, context.CancelFunc) {
	ctx, cancel := context.WithCancel(ownerCtx)
	stopCaller := context.AfterFunc(call.ctx, cancel)
	if call.ctx.Err() != nil {
		cancel()
	}
	return ctx, func() { stopCaller(); cancel() }
}

type controlReply struct {
	value CoordinationResult
	err   error
}

// ControlEndpoint是当前PG或启动Root恢复唯一串行循环的入口。写请求仍无缓冲；
// 正式PG的纯resource_state只有一个私有待处理槽，不另建执行者。HTTP结束只取消
// 该次调用，已持久的原意图/未知效果继续由WAL保存。
// 端点不跨Session复用，旧owner退出后其Done关闭，旧注册不可投递到新owner。
type ControlEndpoint struct {
	worker *PGWorker
	// 启动恢复没有PG客户端；完整VM/Compute及0 boot是独立的只Root绑定。
	// 两种端点共用投递/取消边界，但从不同时运行或复用一次端点跨阶段。
	resource  *ResourceWorker
	session   *Session
	instance  control.Instance
	epoch     control.Uint64
	calls     chan controlCall
	readCalls chan controlCall
	done      chan struct{}
	started   atomic.Bool
}

func (worker *PGWorker) NewControlEndpoint() *ControlEndpoint {
	instance, epoch := worker.Binding()
	return &ControlEndpoint{worker: worker, resource: nil, session: worker.session, instance: instance, epoch: epoch, calls: make(chan controlCall), readCalls: make(chan controlCall, 1), done: make(chan struct{}), started: atomic.Bool{}}
}

func (e *ControlEndpoint) Binding() (control.Instance, control.Uint64) { return e.instance, e.epoch }
func (e *ControlEndpoint) Done() <-chan struct{}                       { return e.done }

func (e *ControlEndpoint) Submit(ctx context.Context, command control.CoordinationCommand) (CoordinationResult, error) {
	var empty CoordinationResult
	if err := command.Validate(); err != nil {
		return empty, err
	}
	instance, epoch := e.Binding()
	if control.Instance(command.Instance) != instance || command.ExpectedOwnerEpoch != epoch {
		return empty, ErrControlUnavailable
	}
	if err := ctx.Err(); err != nil {
		return empty, err
	}
	call := controlCall{ctx: ctx, command: command.Clone(), result: make(chan controlReply, 1)}
	calls := e.calls
	// 只分离纯观察。启动恢复、Begin和所有可能写入的选择沿原无缓冲入口。
	if e.worker != nil && command.Action == control.CoordinationResourceState {
		calls = e.readCalls
	}
	select {
	case <-ctx.Done():
		return empty, ctx.Err()
	case <-e.done:
		return empty, ErrControlUnavailable
	case <-e.session.Context().Done():
		return empty, ErrLeadershipLost
	case calls <- call:
	}
	return e.awaitControlReply(ctx, call.result)
}

func (e *ControlEndpoint) awaitControlReply(ctx context.Context, result <-chan controlReply) (CoordinationResult, error) {
	var empty CoordinationResult
	select {
	case reply := <-result:
		return reply.value, reply.err
	case <-ctx.Done():
		return empty, ctx.Err()
	case <-e.done:
		// Recovery can queue the last reply and retire its endpoint before the
		// submitter is scheduled. Preserve the completed reply across that handoff.
		select {
		case reply := <-result:
			return reply.value, reply.err
		default:
			return empty, ErrControlUnavailable
		}
	case <-e.session.Context().Done():
		return empty, ErrLeadershipLost
	}
}

// 首次签发需要在同一 PG boot 下读取真实 Guest。此时只服务原管理端点的
// 查询，不启动自动策略或伸缩执行器。已有业务历史的实例不能回到首次签发阶段。
func (worker *PGWorker) awaitInitialQualification(ctx context.Context, endpoint *ControlEndpoint, observe func(Tick)) error {
	snapshot, err := worker.session.store.Load(ctx)
	if err != nil {
		return err
	}
	state := snapshot.State()
	instance, _ := worker.Binding()
	if state.Owner != worker.session.Actor() || state.PGInstance == nil || *state.PGInstance != instance {
		return ErrControlUnavailable
	}
	if state.HighWater != nil || state.InitialHeld != nil || state.BudgetHeld != nil || state.CapacityHeld != nil || state.ServiceClosure != nil {
		return fmt.Errorf("%w: qualification source missing for an existing service", ErrServiceSafety)
	}
	ticker := time.NewTicker(2 * time.Second)
	defer ticker.Stop()
	for {
		worker.refreshRuntimeSelection(ctx)
		if observe != nil && worker.runtimeStatus != nil {
			copy := *worker.runtimeStatus
			observe(Tick{Progress: pgexec.AwaitingFact, RuntimeSelection: &copy})
		}
		if worker.qualification != nil {
			return nil
		}
		var call controlCall
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-ticker.C:
			continue
		case call = <-endpoint.readCalls:
		case call = <-endpoint.calls:
		}
		switch call.command.Action {
		case control.CoordinationResourceState, control.CoordinationState:
			readCtx, cancel := call.context(ctx)
			value, err := worker.executeControl(readCtx, call.command)
			cancel()
			call.result <- controlReply{value: value, err: err}
		default:
			call.result <- controlReply{err: ErrControlUnavailable}
		}
	}
}

// 暂停可以沿用已确认的空闲关闭排空连接，原日志不会改写为暂停。
// 只拦截从该关闭启动恢复的三个入口，已有意图的查询、再关闭和结算仍走原协议。
func (worker *PGWorker) blocksSuspendedIdleRecovery(state journal.Model, action control.CoordinationAction) bool {
	switch action {
	case control.CoordinationRecoverServiceLifecycle, control.CoordinationRearmService, control.CoordinationReopenService:
		return worker.selectedSafetyClosedSuspension(state, worker.suspensionOperation)
	default:
		return false
	}
}

// executeControl只能由Run所在goroutine调用，不能从HTTP处理器直接调用各SDK。
// 先检查调用ctx、真实Lease/journal及完整实例，再使用已有领域接口；不持本地
// 注册表/HTTP锁跨网络。错误返回不会清Pending，也不把坏请求变成owner退出。
func (worker *PGWorker) executeControl(ctx context.Context, command control.CoordinationCommand) (CoordinationResult, error) {
	instance, epoch := worker.Binding()
	result := CoordinationResult{ProtocolVersion: 1, Instance: control.CoordinationBinding(instance), OwnerEpoch: epoch, Progress: pgexec.AwaitingFact, Disposition: "", State: nil, ResourceState: nil, HeldSourceSHA256: "", ResourceEvidence: nil}
	if err := command.Validate(); err != nil {
		return result, err
	}
	if control.Instance(command.Instance) != instance || command.ExpectedOwnerEpoch != epoch {
		return result, ErrControlUnavailable
	}
	callCtx, cancel := worker.session.coupledContext(ctx)
	defer cancel()
	if err := callCtx.Err(); err != nil {
		return result, err
	}
	if err := worker.session.Check(callCtx); err != nil {
		return result, err
	}
	// 持久关闭是独立服务栅栏：只允许查询、原Root修复/观察和明确选择原
	// 关闭重放。不能从管理Begin、旧首次开放或取消恢复接口偷偷重开服务。
	safetySnapshot, safetyErr := worker.session.store.Load(callCtx)
	if safetyErr != nil {
		return result, safetyErr
	}
	safetyState := safetySnapshot.State()
	if safetyState.ServiceClosure != nil && !expiredAdmissionControlAllowed(command.Action) ||
		worker.suspensionOperation != "" && command.Action == control.CoordinationBegin {
		return result, ErrServiceSafety
	}
	// 在显式恢复可能推进 PG 写者下界之前拒绝。
	if worker.blocksSuspendedIdleRecovery(safetyState, command.Action) {
		return result, ErrServiceSafety
	}
	callCtx = worker.scopeServiceRecoveryLease(callCtx, command, safetySnapshot)
	var err error
	switch command.Action {
	case control.CoordinationFreezeScopedPrewarm:
		result.Prewarm, err = worker.controlFreezeScopedPrewarm(callCtx, safetySnapshot, *command.Key, *command.PrewarmProvider)
		if err == nil {
			result.Progress = pgexec.Reconciled
		}
	case control.CoordinationPrewarmProviderPlan:
		result.PrewarmPlan, err = worker.controlPrewarmProviderPlan(callCtx, safetySnapshot, *command.Key)
		if err == nil {
			result.Progress = pgexec.Reconciled
		}
	case control.CoordinationStartPrewarm, control.CoordinationStatusPrewarm, control.CoordinationCancelPrewarm, control.CoordinationPrepareScopedPrewarm:
		result.Prewarm, err = worker.controlPrewarm(callCtx, safetySnapshot, command.Action, *command.Key)
		if err == nil {
			result.Progress = pgexec.Reconciled
		}
	case control.CoordinationBeginMigration, control.CoordinationObserveMigrationSource:
		snapshot, disposition, preflight, migrationErr := worker.controlMigration(callCtx, safetySnapshot, *command.Migration, command.Action == control.CoordinationBeginMigration)
		result.Disposition, result.MigrationSource, err = disposition, preflight, migrationErr
		if snapshot != nil {
			state := snapshot.State()
			result.State = &state
		}
		if disposition == journal.Replayed {
			result.Progress = pgexec.Replayed
		}
	case control.CoordinationSuspendCompute:
		result.Progress, err = worker.suspendCompute(callCtx, safetySnapshot, command.Selector)
	case control.CoordinationObserveSuspendedDrain:
		result.SuspensionDrain, err = worker.observeSuspensionDrain(callCtx, safetySnapshot, command.Selector)
		if err == nil {
			result.Progress = pgexec.Reconciled
		}
	case control.CoordinationState:
		result.Progress = pgexec.Idle
		if worker.runtimeStatus != nil {
			copy := *worker.runtimeStatus
			result.RuntimeSelection = &copy
		}
	case control.CoordinationResourceState, control.CoordinationRepairHeld, control.CoordinationObserveHeld:
		if worker.resourceOwner == nil {
			return result, fmt.Errorf("original resource owner is unavailable")
		}
		return worker.resourceOwner.executeResourceControl(callCtx, command)
	case control.CoordinationBeginCacheAllocation:
		var snapshot *journal.Snapshot
		snapshot, result.Disposition, err = worker.beginCacheAllocation(callCtx, *command.Request, *command.Allocation)
		if err == nil {
			result.Progress = pgexec.Idle
			if result.Disposition == journal.Accepted {
				result.Progress = pgexec.Recorded
			}
			if result.Disposition == journal.Replayed {
				result.Progress = pgexec.Replayed
			}
			if snapshot != nil {
				state := snapshot.State()
				result.State = &state
			}
		}
	case control.CoordinationBegin, control.CoordinationCancel:
		var snapshot *journal.Snapshot
		snapshot, err = worker.session.store.Load(callCtx)
		if err == nil {
			if command.Action == control.CoordinationBegin {
				// 墙钟只限制新的Begin；幂等历史查找仍由Model先处理，不能
				// 因管理请求重试时期限已过而丢失原接受结果。
				millis := time.Now().UnixMilli()
				if millis <= 0 {
					return result, fmt.Errorf("invalid coordination wall clock")
				}
				snapshot, result.Disposition, err = worker.session.store.Begin(callCtx, snapshot, worker.session.Actor(), *command.Request, uint64(millis))
			} else {
				snapshot, err = worker.session.store.RequestAbort(callCtx, snapshot, worker.session.Actor(), *command.Key)
			}
			if err == nil {
				result.Progress = pgexec.Idle
				if command.Action == control.CoordinationCancel || result.Disposition == journal.Accepted {
					result.Progress = pgexec.Recorded
				} else if result.Disposition == journal.Replayed {
					result.Progress = pgexec.Replayed
				}
				state := snapshot.State()
				result.State = &state
			}
		}
	case control.CoordinationReplayPG:
		result.Progress, err = worker.ReplayOriginal(callCtx, *command.Key)
	case control.CoordinationReplayQuiesce:
		result.Progress, err = worker.ReplayQuiesceOriginal(callCtx, *command.Key)
	case control.CoordinationReplayAdmission:
		result.Progress, err = worker.ReplayAdmissionOriginal(callCtx, *command.Key)
	case control.CoordinationReplayResource:
		result.Progress, err = worker.ReplayResourceOriginal(callCtx, *command.Key)
	case control.CoordinationRecoverNormalQuota:
		result.Progress, err = worker.RecoverNormalQuotaOriginal(callCtx, *command.Key)
	case control.CoordinationConfirmNormalQuotaDurability:
		result.Progress, err = worker.ConfirmNormalQuotaDurabilityOriginal(callCtx, *command.Key)
	case control.CoordinationReplayPrepare:
		result.Progress, err = worker.ReplayPrepareOriginal(callCtx, *command.Key)
	case control.CoordinationReplayInitial:
		result.Progress, err = worker.ReplayInitialAdmission(callCtx, command.Selector)
	case control.CoordinationReplayServiceClosure:
		_, result.Progress, err = worker.advanceServiceSafety(callCtx, command.Selector)
	case control.CoordinationContinueServiceClosure:
		result.Progress, err = worker.continueServiceClosure(callCtx, command.Selector)
	case control.CoordinationRecoverServiceLifecycle:
		result.Progress, err = worker.recoverServiceLifecycle(callCtx, command.Selector)
	case control.CoordinationRearmService:
		result.Progress, err = worker.rearmServiceLease(callCtx, command.Selector)
	case control.CoordinationContinueServiceRearm:
		result.Progress, err = worker.continueServiceRearm(callCtx, command.Selector)
	case control.CoordinationObserveServiceRearm:
		result.Progress, err = worker.advanceServiceRearm(callCtx, command.Selector, false)
	case control.CoordinationReplayServiceRearm:
		result.Progress, err = worker.advanceServiceRearm(callCtx, command.Selector, true)
	case control.CoordinationReopenService:
		result.Progress, err = worker.reopenService(callCtx, command.Selector)
	case control.CoordinationObserveServiceReopen:
		result.Progress, err = worker.observeServiceReopen(callCtx, command.Selector)
	case control.CoordinationReplayServiceReopen:
		result.Progress, err = worker.replayServiceReopen(callCtx, command.Selector)
	case control.CoordinationCloseServiceReopen:
		result.Progress, err = worker.closeServiceReopen(callCtx, command.Selector, false)
	case control.CoordinationReplayServiceReopenClosure:
		result.Progress, err = worker.replayServiceReopenClosure(callCtx, command.Selector)
	case control.CoordinationContinueServiceReopenClosure:
		result.Progress, err = worker.closeServiceReopen(callCtx, command.Selector, true)
	case control.CoordinationCompleteServiceReopen:
		result.Progress, err = worker.completeServiceReopen(callCtx, command.Selector)
	case control.CoordinationRearmServiceReopen:
		result.Progress, err = worker.rearmServiceReopen(callCtx, command.Selector)
	case control.CoordinationObserveServiceReopenRearm:
		result.Progress, err = worker.advanceReopenLeaseRecovery(callCtx, command.Selector, false)
	case control.CoordinationReplayServiceReopenRearm:
		result.Progress, err = worker.advanceReopenLeaseRecovery(callCtx, command.Selector, true)
	case control.CoordinationRetryServiceReopen:
		result.Progress, err = worker.retryServiceReopen(callCtx, command.Selector)
	case control.CoordinationReplayVM:
		result.Progress, err = worker.ReplayVMOriginal(callCtx, *command.Key)
	case control.CoordinationReplayAbort:
		result.Progress, err = worker.ReplayCommittedAbortOriginal(callCtx, *command.Key)
	case control.CoordinationRecoverUnchanged:
		result.Progress, err = worker.RecoverUnchangedAdmission(callCtx, *command.Key)
	case control.CoordinationRecoverCapacity:
		result.Progress, err = worker.RecoverCapacityAdmission(callCtx, *command.Key)
	default:
		return result, fmt.Errorf("unsupported coordination action")
	}
	if err != nil {
		return result, err
	}
	if result.State == nil {
		snapshot, readErr := worker.session.store.Load(callCtx)
		if readErr != nil {
			return result, readErr
		}
		if snapshot.State().Owner != worker.session.Actor() {
			return result, ErrLeadershipLost
		}
		state := snapshot.State()
		result.State = &state
	}
	return result, nil
}
