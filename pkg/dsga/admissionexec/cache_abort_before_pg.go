package admissionexec

import (
	"context"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

// 私有读接口仅隔离真实生产采证顺序，不提供替换 Executor 原读者的配置入口。
// 不含 setter、恢复、WAL 或预算写方法；对象关系仍由原 journal 观察合同校验。
type abortBeforePGRootReader interface {
	Binding() (resourceguard.Identity, control.Uint64)
	Pending() *resourceguard.Command
	NormalQuotaPending() *resourceguard.NormalQuotaEnvelope
	ArrayAuthorityPending() *resourceguard.ArrayAuthorityCommand
	PendingHeldRepair() *resourceguard.HeldRepairRequest
	ObserveMigrationIdle(context.Context) (resourceguard.MigrationIdleReadback, error)
	ObserveNormalQuota(context.Context, resourceguard.NormalQuotaEnvelope) (resourceguard.NormalQuotaEvidence, error)
	InspectState(context.Context) (resourceguard.View, error)
	InspectProcess(context.Context) (resourceguard.ProcessIdentity, error)
}

type abortBeforePGNativeReader interface {
	Binding() (control.Instance, control.Uint64)
	Pending() *control.Request
	PendingLFCAllocation() *control.LFCAllocationRequest
	Fence(context.Context, control.FenceRequest) (control.FenceResponse, error)
	ProviderCost(context.Context) (control.ProviderCostResponse, error)
	LFCAllocationStatus(context.Context, control.LFCAllocationRequest) (control.LFCAllocationResponse, error)
}

func collectAbortBeforePG(ctx context.Context, m journal.Model, actor journal.Owner, root abortBeforePGRootReader, pg abortBeforePGNativeReader) (journal.Plan2AbortBeforePGObservation, error) {
	var zero journal.Plan2AbortBeforePGObservation
	if ctx == nil || ctx.Err() != nil || root == nil || pg == nil || m.Validate() != nil || m.Owner != actor || actor.Validate() != nil ||
		m.Active == nil || m.Active.AllocationPlan == nil || m.Active.AllocationPlan.ProtocolVersion != 2 ||
		m.Active.Origin != actor || !m.Active.AbortRequested || m.Active.Cleanup != nil || m.Active.Request.Kind != control.Grow ||
		m.ResourceIdentity == nil || m.PGInstance == nil || m.Migration != nil || m.ServiceClosure != nil {
		return zero, fmt.Errorf("original Plan2 cancellation is not at the before-PG observation boundary")
	}
	identity, epoch := root.Binding()
	instance, pgEpoch := pg.Binding()
	if identity != *m.ResourceIdentity || epoch != actor.Epoch || instance != *m.PGInstance || pgEpoch != actor.Epoch {
		return zero, fmt.Errorf("original Plan2 cancellation readers changed their binding")
	}
	if root.Pending() != nil || root.NormalQuotaPending() != nil || root.ArrayAuthorityPending() != nil || root.PendingHeldRepair() != nil ||
		pg.Pending() != nil || pg.PendingLFCAllocation() != nil {
		return zero, resourceguard.ErrUnknown
	}
	var peak, stop *journal.Step
	seenPG := false
	for i := range m.Active.Steps {
		s := &m.Active.Steps[i]
		if s.Phase == journal.Unconfirmed {
			return zero, resourceguard.ErrUnknown
		}
		if s.Action == journal.ResizePG {
			seenPG = true
		}
		if seenPG {
			if s.Phase != journal.Planned {
				return zero, fmt.Errorf("original Plan2 cancellation cannot cross a PG or later dispatch")
			}
			continue
		}
		if s.Phase != journal.Settled || s.Observation == nil || s.Observation.Result != journal.Completed {
			return zero, fmt.Errorf("original Plan2 cancellation predecessor remains incomplete")
		}
		if s.Action == journal.ReserveCacheNormal {
			peak = s
		}
		if s.Action == journal.RepartitionLFCBefore {
			stop = s
		}
	}
	if !seenPG || peak == nil || stop == nil {
		return zero, fmt.Errorf("original Plan2 cancellation lost peak, stopped LFC or PG step")
	}
	peakCommand, err := m.Active.NormalCacheCommand(*peak)
	if err != nil {
		return zero, err
	}
	stopCommand, err := m.Active.LFCCommand(*stop)
	if err != nil {
		return zero, err
	}
	var facts journal.Plan2AbortBeforePGFacts
	if facts.RootBefore, err = root.ObserveMigrationIdle(ctx); err != nil {
		return zero, err
	}
	if facts.Peak, err = root.ObserveNormalQuota(ctx, peakCommand); err != nil {
		return zero, err
	}
	if facts.RootView, err = root.InspectState(ctx); err != nil {
		return zero, err
	}
	if facts.Process, err = root.InspectProcess(ctx); err != nil {
		return zero, err
	}
	if facts.Fence, err = pg.Fence(ctx, control.FenceRequest{ProtocolVersion: 1, Instance: instance, IssuerEpoch: actor.Epoch}); err != nil {
		return zero, err
	}
	if facts.Provider, err = pg.ProviderCost(ctx); err != nil {
		return zero, err
	}
	if facts.LFC, err = pg.LFCAllocationStatus(ctx, stopCommand); err != nil {
		return zero, err
	}
	if facts.RootAfter, err = root.ObserveMigrationIdle(ctx); err != nil {
		return zero, err
	}
	// typed 生产调用直接绑定原 Snapshot；只有独立原始 wire 才使用 r03 Decode。
	return m.ObservePlan2AbortBeforePG(actor, facts)
}

func bindAbortBeforePGCapacity(o journal.Plan2AbortBeforePGObservation, p budget.Prepared, c budget.ReconciledCapacity) error {
	rootSHA, err := budget.RootDigest(o.RetainedRootAggregate)
	if err != nil || c.Validate() != nil || !reflect.DeepEqual(p, o.Prepared) || c.Request != o.Plan.Request ||
		c.IssuerEpoch != o.Owner.Epoch || c.RootSHA256 != rootSHA || c.PGAggregate != o.RetainedRootAggregate.Bound ||
		c.Buffers != o.ObservedBuffers || c.CapacityGeneration != o.Facts.Fence.Observed.CapacityGeneration ||
		c.InitialVM != nil || c.VM.Request != o.Plan.Request || c.VM.PreparedSHA256 != o.PreparedSHA256 ||
		c.ValidateCurrent(p.Shared, o.Owner.Epoch, c.VMMemoryBytes) != nil {
		return fmt.Errorf("original Plan2 cancellation observation differs from actual prepared capacity")
	}
	return nil
}

// 原 checkReconciled 已核真实 VM/Host/Outside。此处再夹住实际 native/Root
// 观察，随后重核原 claims、Runner 与同 VM RV；下一行才可构造写前 Cleanup。
// 观察只在 Cleanup 写前消费；不能在 CAS 后重新生成旧 ModelSHA。
func (e *Executor) verifyAbortBeforePG(ctx context.Context, s *journal.Snapshot, p budget.Prepared, c budget.ReconciledCapacity) error {
	_, err := e.observeAbortBeforePG(ctx, s, p, c)
	return err
}

func (e *Executor) observeAbortBeforePG(ctx context.Context, s *journal.Snapshot, p budget.Prepared, c budget.ReconciledCapacity) (journal.Plan2AbortBeforePGObservation, error) {
	var zero journal.Plan2AbortBeforePGObservation
	if e.resources == nil || e.client == nil || e.claims == nil || e.runner == nil || s == nil || !s.Dispatchable() {
		return zero, fmt.Errorf("original Plan2 cancellation requires all production readers")
	}
	sources, err := e.claims.ReadReconciled(ctx, s, c)
	if err != nil {
		return zero, err
	}
	m := s.State()
	o, err := collectAbortBeforePG(ctx, m, e.actor, e.resources, e.client)
	if err != nil {
		return zero, err
	}
	if err = bindAbortBeforePGCapacity(o, p, c); err != nil {
		return zero, err
	}
	if err = e.claims.CheckOutside(ctx, o.Prepared); err != nil {
		return zero, err
	}
	native, initial, err := e.reconciledNative(ctx, m)
	if err != nil {
		return zero, err
	}
	if initial != nil || !reflect.DeepEqual(native, c.VM) {
		return zero, fmt.Errorf("original Plan2 cancellation Runner capacity changed")
	}
	if err = e.claims.RecheckReconciled(ctx, s, c, sources); err != nil {
		return zero, err
	}
	if err = e.sameSnapshot(ctx, s); err != nil {
		return zero, err
	}
	return o, nil
}
