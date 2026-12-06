package admissionexec

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

// 取消只承接原 peak 和已退出的原 LFC0，不借取消重发 PG、VM、Host 或开门。
// 原始观察在写前 CAS 消费；Root envelope 的新 revision 只序列化这一阶段，
// 不改变任何父预算数字。真实 P0 仍只能由 Root 原可信 Source 派生。
func cacheAbortBeforePGCommand(o journal.Plan2AbortBeforePGObservation, before budget.ReconciledCapacity) (budget.ReconciledAbortCommand, error) {
	if o.Plan.ProtocolVersion != 2 || o.Plan.Validate() != nil || o.Plan.NormalOrigin == nil ||
		o.Facts.RootView.CacheCancellationProtocolVersion != resourceguard.CacheCancellationProtocolVersion ||
		o.PeakStep.Ordinal == 0 || o.RetainedRootAggregate.Held == nil {
		return budget.ReconciledAbortCommand{}, fmt.Errorf("before-PG cancellation lost original peak")
	}
	peak := *o.RetainedRootAggregate.Held
	command := peak
	command.Revision++ // envelope.Validate 拒绝原最大 revision 及回绕。
	var stopped control.LFCAllocationRequest
	if json.Unmarshal(o.StoppedLFCStep.Command, &stopped) != nil {
		return budget.ReconciledAbortCommand{}, fmt.Errorf("before-PG cancellation lost original LFC command")
	}
	envelope := resourceguard.NormalQuotaEnvelope{ProtocolVersion: 3, Phase: resourceguard.CacheCancelBeforePGRetainParentPhase,
		Command: command, PGRequest: o.Plan.Request, PGFence: o.Plan.NormalOrigin.Fence,
		CacheQuota: &resourceguard.NormalCacheQuotaContext{ProtocolVersion: 3, CancelPeak: &peak,
			LFCRequest: stopped, LFCObserved: o.Facts.LFC, Provider: o.Facts.Provider}}
	return budget.NewCacheAbortBeforePGCommand(o.Plan, o.PreparedSHA256, budget.CacheAbortBeforePGContext{
		ModelSequence: o.ModelSequence, ModelSHA256: o.ModelSHA256, Before: before,
		BeforeRoot: o.RetainedRootAggregate, PeakOrdinal: o.PeakStep.Ordinal, Peak: o.Facts.Peak, Root: envelope})
}

// 此读回不授予新派发。Root 原五阶段/原 Source/叶 inode 必须完成，随后
// 独立核当前 PG、四数组 Provider、原 LFC 退出、VM/Host/Outside 与 VM RV。
// SDK 未知只有同一原 normal-observe 的实际回复可以消除，另一领域不代清。
func (e *Executor) readCacheAbortBeforePG(ctx context.Context, s *journal.Snapshot, prepared budget.Prepared, c budget.ReconciledAbortCommand, step journal.Step, query bool) (budget.CacheAbortBeforePGReceipt, error) {
	return e.readCacheAbortBeforePGAt(ctx, s, prepared, c, step, query, nil)
}

func (e *Executor) readCacheAbortBeforePGAt(ctx context.Context, s *journal.Snapshot, prepared budget.Prepared, c budget.ReconciledAbortCommand, step journal.Step, query bool, selected *control.AdmissionRequest) (budget.CacheAbortBeforePGReceipt, error) {
	var zero budget.CacheAbortBeforePGReceipt
	if s == nil || step.DispatchedBy == nil || step.Action != journal.AbortReconcile || c.ProtocolVersion != 3 ||
		c.ValidateFor(step.DispatchedBy.Epoch) != nil || s.State().CheckReconciledPlan(c) != nil ||
		e.resources == nil || e.claims == nil || e.runner == nil || e.client == nil {
		return zero, fmt.Errorf("before-PG cancellation requires complete original production domains")
	}
	pending, closing := e.client.PendingAdmission()
	if pending != nil && (selected == nil || *pending != *selected) || closing != nil || e.client.Pending() != nil || e.client.PendingLFCAllocation() != nil ||
		e.resources.ArrayAuthorityPending() != nil || e.resources.PendingHeldRepair() != nil {
		return zero, resourceguard.ErrUnknown
	}
	normal, err := e.resources.ObserveNormalQuota(ctx, c.CacheBeforePG.Root)
	if err != nil || c.MatchCacheAbortBeforePGRoot(normal) != nil {
		return zero, fmt.Errorf("before-PG cancellation original Root remains unconfirmed: %w", errors.Join(resourceguard.ErrUnknown, err))
	}
	_, fence, shared, root, err := e.checkReconciled(ctx, s, prepared, &c.Capacity)
	if err != nil {
		return zero, err
	}
	provider, err := e.client.ProviderCost(ctx)
	if err != nil {
		return zero, err
	}
	lfc, err := e.client.LFCAllocationStatus(ctx, c.CacheBeforePG.Root.CacheQuota.LFCRequest)
	if err != nil {
		return zero, err
	}
	// 实际来源变化不能在最后一轮 VM CAS 前被旧 Root 回执隐藏。
	normal, err = e.resources.ObserveNormalQuota(ctx, c.CacheBeforePG.Root)
	if err != nil {
		return zero, err
	}
	r := budget.CacheAbortBeforePGReceipt{ProtocolVersion: 1, Scope: budget.CacheAbortBeforePGScope,
		CommandSHA256: step.CommandSHA256, Query: query, ResourceEpoch: e.actor.Epoch,
		Root: normal, PGAggregate: root, Fence: fence, Shared: shared, Provider: provider, LFC: lfc}
	if selected == nil {
		err = r.ValidateFor(c, step.CommandSHA256, step.DispatchedBy.Epoch, e.actor.Epoch)
	} else {
		m := s.State()
		closure := m.ServiceClosure
		if closure == nil || closure.CleanupRecovery == nil || closure.CleanupRecovery.CacheBeforePG == nil || closure.Reopen == nil ||
			closure.Reopen.Request != *selected || m.CheckStableServiceRecovery() != nil || !serviceActualGate(closure, r.Shared.Observed) {
			return zero, fmt.Errorf("before-PG service audit lost independently selected original reopen WAL")
		}
		if r.Shared.Observed.AdmissionOpen {
			err = r.ValidateForServiceBoundary(c, step.CommandSHA256, step.DispatchedBy.Epoch, e.actor.Epoch, *selected)
		} else {
			// 首次重开派发前仍须确认原关闭；原独立再关闭亦保持严格取消
			// 回执。只有已经观察到准确选中的开门才走上面的独立审计。
			err = r.ValidateFor(c, step.CommandSHA256, step.DispatchedBy.Epoch, e.actor.Epoch)
		}
	}
	if err != nil {
		return zero, err
	}
	if err = e.sameSnapshot(ctx, s); err != nil {
		return zero, err
	}
	return r, nil
}

func (e *Executor) advanceCacheAbortBeforePG(ctx context.Context, s *journal.Snapshot, prepared budget.Prepared, preparedSHA string, replay *control.Key, selected bool) (bool, pgexec.Progress, error) {
	m, op := s.State(), s.State().Active
	if selected {
		return true, pgexec.AwaitingFact, fmt.Errorf("before-PG cancellation cannot select a new admission opening")
	}
	if replay != nil {
		// Root 原重放另由 Owner 的原 normal recovery selector 处理；本入口
		// 不能把旧 Admission replay 或普通 advance 变成另一次 Root Apply。
		return true, pgexec.AwaitingFact, fmt.Errorf("before-PG cancellation requires original normal-quota recovery selector")
	}
	if op == nil || op.AllocationPlan == nil || op.AllocationPlan.ProtocolVersion != 2 || m.ServiceClosure != nil {
		return true, pgexec.AwaitingFact, fmt.Errorf("before-PG cancellation is outside original active boundary")
	}
	step := op.Cleanup
	var command budget.ReconciledAbortCommand
	query := step != nil
	if step == nil {
		before, _, _, _, err := e.checkReconciled(ctx, s, prepared, nil)
		if err != nil {
			return true, pgexec.AwaitingFact, err
		}
		o, err := e.observeAbortBeforePG(ctx, s, prepared, before)
		if err != nil {
			return true, pgexec.AwaitingFact, err
		}
		command, err = cacheAbortBeforePGCommand(o, before)
		if err != nil {
			return true, pgexec.AwaitingFact, err
		}
		var dispatch *journal.Dispatch
		s, dispatch, err = e.store.StartCacheAbortBeforePGCleanup(ctx, s, e.actor, op.Request.Key, command, o)
		if err != nil {
			return true, pgexec.AwaitingFact, err
		}
		if dispatch == nil || dispatch.Step.DispatchedBy == nil || *dispatch.Step.DispatchedBy != e.actor {
			return true, pgexec.AwaitingFact, resourceguard.ErrUnknown
		}
		step = &dispatch.Step
		// 唯一首次写：已取得原 VM UID/RV 的 Cleanup CAS 确认。丢回复或
		// 失败保留完整原 Command；下一轮只观察，绝不自动重放未知写。
		if _, err = e.resources.ApplyNormalQuota(ctx, command.CacheBeforePG.Root); err != nil {
			return true, pgexec.AwaitingFact, err
		}
	} else {
		if step.DispatchedBy == nil || step.TargetID != e.instance.ComputeInstanceID || json.Unmarshal(step.Command, &command) != nil ||
			command.ProtocolVersion != 3 || command.PreparedSHA256 != preparedSHA || command.ValidateFor(step.DispatchedBy.Epoch) != nil ||
			m.CheckReconciledPlan(command) != nil || !reflect.DeepEqual(command.AllocationPlan, op.AllocationPlan) {
			return true, pgexec.AwaitingFact, fmt.Errorf("before-PG cancellation changed original Cleanup")
		}
		if step.Phase == journal.Unconfirmed {
			if err := e.resources.RetainNormalQuota(command.CacheBeforePG.Root); err != nil {
				return true, pgexec.AwaitingFact, err
			}
		}
	}
	receipt, err := e.readCacheAbortBeforePG(ctx, s, prepared, command, *step, query)
	if err != nil {
		return true, pgexec.AwaitingFact, err
	}
	if step.Phase == journal.Settled {
		if _, err = s.State().CapacityFor(op.Request); err != nil {
			return true, pgexec.AwaitingFact, err
		}
		_, err = e.store.Finish(ctx, s, e.actor, op.Request.Key)
	} else {
		raw, marshalErr := json.Marshal(receipt)
		if marshalErr != nil {
			return true, pgexec.AwaitingFact, marshalErr
		}
		_, err = e.store.Record(ctx, s, e.actor, op.Request.Key, journal.Observation{Key: op.Request.Key,
			RequestSHA256: op.RequestSHA256, CommandSHA256: step.CommandSHA256, Ordinal: step.Ordinal,
			Action: journal.AbortReconcile, Result: journal.Completed, SourceID: e.instance.ComputeInstanceID, Data: raw})
	}
	if err != nil {
		return true, pgexec.AwaitingFact, err
	}
	return true, pgexec.Recorded, nil
}
