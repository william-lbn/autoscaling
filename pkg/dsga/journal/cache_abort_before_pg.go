package journal

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func (m Model) validateCacheCancellationFormat() error {
	if m.CacheCancellationFormat > 1 || m.CacheCancellationFormat == 1 && m.HighWater == nil {
		return fmt.Errorf("invalid orthogonal cache cancellation format")
	}
	check := func(s *Step) error {
		if s == nil {
			return nil
		}
		var fields map[string]json.RawMessage
		if json.Unmarshal(s.Command, &fields) != nil {
			return nil
		}
		_, has := fields["cache_before_pg"]
		var header struct {
			ProtocolVersion uint32 `json:"protocol_version"`
		}
		_ = json.Unmarshal(s.Command, &header)
		_, hasCapacity := fields["capacity"]
		if !has && !(hasCapacity && header.ProtocolVersion == 3) {
			return nil
		}
		var c budget.ReconciledAbortCommand
		if m.CacheCancellationFormat != 1 || s.DispatchedBy == nil || json.Unmarshal(s.Command, &c) != nil || c.ProtocolVersion != 3 ||
			c.ValidateFor(s.DispatchedBy.Epoch) != nil || c.CacheBeforePG.ModelSequence >= m.Sequence {
			return fmt.Errorf("before-PG cancellation lost its explicit format or original model boundary")
		}
		if s.Phase == Settled && (s.Observation == nil || s.Observation.Result != Completed) {
			return fmt.Errorf("before-PG Root effect cannot be turned into rejected/no-effect Cleanup")
		}
		return nil
	}
	if m.Active != nil {
		if err := check(m.Active.Cleanup); err != nil {
			return err
		}
	}
	for _, h := range m.History {
		if err := check(h.Operation.Cleanup); err != nil {
			return err
		}
	}
	if m.CapacityHeld != nil {
		return check(&m.CapacityHeld.Cleanup)
	}
	return nil
}

// 唯一新 Cleanup 入口在 next/CAS 前消费原观察。后续恢复只读已冻结的原
// Command，不能针对带 Cleanup 的新 Model 重新生成旧 ModelSHA。
func (m Model) StartCacheAbortBeforePGCleanup(actor Owner, key control.Key, command budget.ReconciledAbortCommand, o Plan2AbortBeforePGObservation) (Model, error) {
	if m.Validate() != nil || o.ValidateFor(m, actor) != nil || m.Active == nil || m.Active.Request.Key != key ||
		o.Facts.RootView.CacheCancellationProtocolVersion != resourceguard.CacheCancellationProtocolVersion ||
		command.ProtocolVersion != 3 || command.ValidateFor(actor.Epoch) != nil || command.CacheBeforePG == nil ||
		!reflect.DeepEqual(command.AllocationPlan, &o.Plan) || command.PreparedSHA256 != o.PreparedSHA256 ||
		command.CacheBeforePG.ModelSequence != o.ModelSequence || command.CacheBeforePG.ModelSHA256 != o.ModelSHA256 ||
		!reflect.DeepEqual(command.CacheBeforePG.BeforeRoot, o.RetainedRootAggregate) ||
		command.CacheBeforePG.PeakOrdinal != o.PeakStep.Ordinal || !reflect.DeepEqual(command.CacheBeforePG.Peak, o.Facts.Peak) {
		return m, fmt.Errorf("before-PG Cleanup does not match the original pre-CAS observation")
	}
	b, p := command.CacheBeforePG.Before, o.Prepared
	if p.OutsideClaim == nil || b.OutsideClaim != *p.OutsideClaim || b.OutsideRequest != p.Request ||
		b.VMBeforeMemoryBytes != p.VMBeforeMemoryBytes || b.RunnerPodName != p.RunnerPodName || b.RunnerRestartCount != p.RunnerRestartCount ||
		b.SystemOutsidePG != p.SystemOutsidePG || b.Transition != p.Transition || b.Safety != p.Safety ||
		b.GuestUsableMemoryBytes < p.GuestUsableMemoryBytes || b.GuestUsableMemoryBytes > o.Facts.RootView.Actual.GuestMemTotalBytes {
		return m, fmt.Errorf("before-PG Cleanup changed original paid Outside/VM/Guest responsibility")
	}
	var stopped *Step
	for i := range m.Active.Steps {
		if m.Active.Steps[i].Action == RepartitionLFCBefore {
			stopped = &m.Active.Steps[i]
		}
	}
	if stopped == nil {
		return m, fmt.Errorf("before-PG Cleanup lost original LFC step")
	}
	l, err := m.Active.LFCCommand(*stopped)
	if err != nil || l != command.CacheBeforePG.Root.CacheQuota.LFCRequest ||
		!reflect.DeepEqual(command.CacheBeforePG.Root.CacheQuota.LFCObserved, o.Facts.LFC) {
		return m, fmt.Errorf("before-PG Cleanup changed original LFC request/ordinal/observation")
	}
	raw, err := json.Marshal(command)
	if err != nil || len(raw) > budget.MaxCacheAbortBeforePGCommandBytes {
		return m, fmt.Errorf("before-PG Cleanup exceeds bounded execution command")
	}
	return m.startCleanup(actor, key, key.Instance.ComputeInstanceID, raw, true)
}

func (s *Store) StartCacheAbortBeforePGCleanup(ctx context.Context, snapshot *Snapshot, actor Owner, key control.Key, command budget.ReconciledAbortCommand, o Plan2AbortBeforePGObservation) (*Snapshot, *Dispatch, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, nil, err
	}
	if !snapshot.Dispatchable() {
		return nil, nil, fmt.Errorf("before-PG Cleanup requires original dispatchable VM")
	}
	next, err := snapshot.model.StartCacheAbortBeforePGCleanup(actor, key, command, o)
	if err != nil {
		return nil, nil, err
	}
	return s.dispatch(ctx, snapshot, next, actor, key, AbortReconcile)
}

func (m Model) validateCapacityCleanupReceipt(s Step, c budget.ReconciledAbortCommand) error {
	if s.DispatchedBy == nil || s.Observation == nil || m.ResourceIdentity == nil {
		return fmt.Errorf("incomplete original Cleanup receipt")
	}
	if c.ProtocolVersion == 3 {
		var receipt budget.CacheAbortBeforePGReceipt
		if json.Unmarshal(s.Observation.Data, &receipt) != nil || receipt.PGAggregate.Identity != *m.ResourceIdentity ||
			receipt.ValidateFor(c, s.CommandSHA256, s.DispatchedBy.Epoch, m.Owner.Epoch) != nil {
			return fmt.Errorf("before-PG Cleanup lacks original actual Root/native receipt")
		}
		return nil
	}
	var receipt budget.ReconciledAbortReceipt
	if json.Unmarshal(s.Observation.Data, &receipt) != nil || receipt.PGAggregate.Identity != *m.ResourceIdentity || receipt.ValidateFor(c, s.DispatchedBy.Epoch, m.Owner.Epoch) != nil {
		return fmt.Errorf("reconciled Cleanup lacks original receipt")
	}
	return nil
}
