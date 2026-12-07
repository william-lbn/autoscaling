package journal

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"
	"sync"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
)

// ServiceCleanupRecovery只复核原取消清理中的资源/预算，不补写原Cleanup成功。
// 三类取消使用原实际容量、原完整目标或原旧容量，不能把取消目标当作实际值。
// 原Active/旧永久头/原开放未知保持不变；后继独立开放完整完成CAS才可结案。
// Finalization只保存旧完整预算的原Step，不嵌套旧Model/Lifecycle/恢复永久头，
// 因此连续取消不会把之前所有恢复上下文递归塞进新证明。
type ServiceCleanupRecovery struct {
	Origin           Owner                      `json:"origin"`
	RecordedSequence control.Uint64             `json:"recorded_sequence"`
	Incarnation      string                     `json:"incarnation"`
	OperationSHA256  string                     `json:"operation_sha256"`
	Kind             string                     `json:"kind"`
	Closed           control.AdmissionRequest   `json:"closed"`
	ClosedSequence   control.Uint64             `json:"closed_sequence"`
	Fence            control.FenceResponse      `json:"issuer_fence"`
	Current          control.SharedCostResponse `json:"current"`
	PGAggregate      budget.RootAggregate       `json:"pg_aggregate"`
	Finalization     *Step                      `json:"finalization,omitempty"`
	// 随永久预算保留独立拒绝隔离，不借生命周期淘汰丢掉原拒绝的对账证据。
	PGRejection *ServicePGRejection `json:"pg_rejection,omitempty"`
	// c3 的预期 After 不能由普通 current/Root 值升级成实际预算；独立
	// 恢复必须保存同原 Cleanup SHA 的真实五阶段 Root/native 回执。
	CacheBeforePG *budget.CacheAbortBeforePGReceipt `json:"cache_before_pg,omitempty"`
}

// 实际容量恢复的永久头保留原完整操作及原Cleanup（包括Unknown），独立证明
// 与原步骤分开。它不是业务目标成功，也不提供重发旧开放/资源动作的权限。
type RecoveredCapacityOrigin struct {
	Original Operation              `json:"original"`
	Proof    ServiceCleanupRecovery `json:"proof"`
}

// The active closure, terminal history and retained capacity can all carry the
// same command. Reuse its strict decoding by exact bytes. Callers must treat the
// returned command as immutable and still validate it against their own proof.
var actualCleanupCommand struct {
	sync.Mutex
	raw     string
	decoded budget.ReconciledAbortCommand
}

func decodeActualCleanupCommand(raw []byte) (budget.ReconciledAbortCommand, error) {
	cache := &actualCleanupCommand
	cache.Lock()
	if cache.raw != "" && cache.raw == string(raw) {
		decoded := cache.decoded
		cache.Unlock()
		return decoded, nil
	}
	cache.Unlock()

	var decoded budget.ReconciledAbortCommand
	if err := json.Unmarshal(raw, &decoded); err != nil {
		return budget.ReconciledAbortCommand{}, err
	}
	cache.Lock()
	cache.raw, cache.decoded = string(raw), decoded
	cache.Unlock()
	return decoded, nil
}

func decodeCleanupCommand(s Step) (string, budget.ReconciledAbortCommand) {
	actual, err := decodeActualCleanupCommand(s.Command)
	if err == nil {
		return "actual", actual
	}
	var committed budget.CommittedAbortCommand
	if json.Unmarshal(s.Command, &committed) == nil {
		return "committed", actual
	}
	return "unchanged", actual
}

// basis仅用于历史证明的结构核验，不是可派发Model，不调用Validate或网络。
// 预算Step来自恢复时的真实永久头；不制造原步骤Completed，不带旧恢复头，
// 外部来源真实性仍由生产执行器在保存/开放/完成前分别重新认证。
func (p ServiceCleanupRecovery) basis(op Operation) Model {
	id, instance, key := p.PGAggregate.Identity, op.Request.Key.Instance, op.Request.Key
	var m Model
	m.ProtocolVersion, m.VMUID, m.Incarnation, m.Sequence = 18, instance.VMUID, p.Incarnation, p.RecordedSequence
	m.Owner, m.HighWater, m.Active, m.ResourceIdentity, m.PGInstance = p.Origin, &key, &op, &id, &instance
	if p.Finalization != nil {
		at := control.Uint64(1)
		if op.PriorBudgetBoundary != nil {
			at = op.PriorBudgetBoundary.RecordedSequence
		}
		m.BudgetHeld = &HeldBudget{ProtocolVersion: 1, Identity: id, RecordedSequence: at, Finalization: cloneStep(*p.Finalization), Recovery: nil}
	}
	return m
}

func (p ServiceCleanupRecovery) boundary(op Operation, c budget.ReconciledAbortCommand) (CleanupServiceBoundary, error) {
	m := p.basis(op)
	if p.Kind != "actual" {
		if p.CacheBeforePG != nil {
			return CleanupServiceBoundary{}, fmt.Errorf("legacy cleanup cannot carry before-PG execution evidence")
		}
		return m.cleanupServiceBoundary()
	}
	s := op.Cleanup
	if p.Finalization != nil || s == nil || s.DispatchedBy == nil || c.ValidateFor(s.DispatchedBy.Epoch) != nil || m.reconciledResourcePattern(op, c) != nil {
		return CleanupServiceBoundary{}, fmt.Errorf("cleanup recovery lost original actual-capacity plan")
	}
	// InitialOutside已逐字位于原Cleanup命令中。保存Proof时还须与当时真实
	// 永久头匹配；历史结构核验只核其原身份/完整值，不能向当前配置找替身。
	if i := c.Capacity.InitialOutside; i != nil && (i.Incarnation != p.Incarnation || i.PGAggregate.Identity != p.PGAggregate.Identity) {
		return CleanupServiceBoundary{}, fmt.Errorf("cleanup recovery changed original initial outside")
	}
	if c.ProtocolVersion == 3 {
		r := p.CacheBeforePG
		if r == nil || !r.Query || r.ValidateFor(c, s.CommandSHA256, s.DispatchedBy.Epoch, p.Origin.Epoch) != nil ||
			r.ResourceEpoch != p.Origin.Epoch || !reflect.DeepEqual(r.Fence, p.Fence) || !reflect.DeepEqual(r.Shared, p.Current) || !reflect.DeepEqual(r.PGAggregate, p.PGAggregate) {
			return CleanupServiceBoundary{}, fmt.Errorf("before-PG service recovery lacks original actual execution evidence")
		}
	} else if p.CacheBeforePG != nil {
		return CleanupServiceBoundary{}, fmt.Errorf("legacy cleanup cannot carry before-PG execution evidence")
	}
	if s.Phase == Settled {
		if s.Observation == nil || s.Observation.Result != Completed || m.validateCapacityCleanupReceipt(*s, c) != nil {
			return CleanupServiceBoundary{}, fmt.Errorf("cleanup recovery changed original settled actual receipt")
		}
	} else if s.Phase != Unconfirmed {
		return CleanupServiceBoundary{}, fmt.Errorf("cleanup recovery cannot cover rejected actual cleanup")
	}
	return CleanupServiceBoundary{Admission: c.Admission, CapacityGeneration: c.Capacity.CapacityGeneration, BudgetCommitmentID: c.Capacity.Request.BudgetCommitmentID}, nil
}

func (p ServiceCleanupRecovery) validate(op Operation) error {
	digest, err := operationClosureDigest(&op)
	if op.Validate() != nil || op.Cleanup == nil || op.Cleanup.DispatchedBy == nil || !op.AbortRequested || p.Origin.Validate() != nil || !validIncarnation(p.Incarnation) || p.RecordedSequence == 0 || err != nil || p.OperationSHA256 != digest || p.basis(op).validateOwners(op) != nil || p.PGAggregate.Validate() != nil {
		return fmt.Errorf("cleanup recovery changed original cancellation or authenticated resource binding")
	}
	kind, actual := decodeCleanupCommand(*op.Cleanup)
	if p.Kind != kind {
		return fmt.Errorf("cleanup recovery changed original cancellation or authenticated resource binding")
	}
	if _, err := op.OriginalPGRejection(); err == nil && p.PGRejection == nil {
		return fmt.Errorf("cleanup recovery cannot omit independent PG rejection barrier")
	}
	if p.PGRejection != nil && (p.PGRejection.validate(op) != nil || p.PGRejection.RecordedSequence >= p.RecordedSequence || p.PGRejection.Origin.Epoch > p.Origin.Epoch || p.PGRejection.Origin.Epoch == p.Origin.Epoch && p.PGRejection.Origin != p.Origin || p.PGRejection.Closed != p.Closed || p.PGRejection.ClosedSequence != p.ClosedSequence) {
		return fmt.Errorf("cleanup recovery lost original independent PG rejection barrier")
	}
	b, err := p.boundary(op, actual)
	q, current := p.Closed, p.Current
	if err != nil || q.Validate() != nil || q.Open || q.Instance != op.Request.Key.Instance || q.IssuerEpoch > p.Origin.Epoch || q.ExpectedCapacityGeneration != b.CapacityGeneration || q.BudgetCommitmentID != b.BudgetCommitmentID || p.ClosedSequence == 0 || p.ClosedSequence >= p.RecordedSequence || current.ValidateFor(q.Instance) != nil || current.Observed.AdmissionOpen || current.Observed.AdmissionRevision != q.Revision || current.Observed.CapacityGeneration != q.ExpectedCapacityGeneration || p.Fence.Disposition != control.Fenced || p.Fence.ValidateFor(control.FenceRequest{ProtocolVersion: 1, Instance: q.Instance, IssuerEpoch: p.Origin.Epoch}, q.Instance) != nil || current.Observed.CapacityGeneration < p.Fence.Observed.CapacityGeneration || p.PGAggregate.Identity.VMUID != q.Instance.VMUID || p.PGAggregate.Identity.ComputeInstanceID != q.Instance.ComputeInstanceID {
		return fmt.Errorf("cleanup recovery lacks exact original closed budget and current owner fence")
	}
	if b.Admission != nil && q.ClosesOver(*b.Admission) != nil {
		return fmt.Errorf("cleanup recovery does not fence late original admission")
	}
	if p.Kind == "actual" {
		if actual.Capacity.ValidateCurrent(current, p.Origin.Epoch, actual.Capacity.VMMemoryBytes) != nil || actual.Capacity.PGAggregate != p.PGAggregate.Bound {
			return fmt.Errorf("cleanup recovery no longer covers exact original actual capacity")
		}
		hash, err := budget.RootDigest(p.PGAggregate)
		if err != nil || hash != actual.Capacity.RootSHA256 {
			return fmt.Errorf("cleanup recovery replaced original actual root source")
		}
		return nil
	}
	if p.Finalization == nil || p.Finalization.Observation == nil {
		return fmt.Errorf("cleanup recovery lost exact retained complete budget")
	}
	var c budget.FinalizationCommand
	var f budget.Finalized
	if json.Unmarshal(p.Finalization.Command, &c) != nil || c.Validate() != nil || json.Unmarshal(p.Finalization.Observation.Data, &f) != nil || !reflect.DeepEqual(c.Finalized, f) || p.Finalization.Phase != Settled || p.Finalization.Observation.Result != Completed || f.Aggregate == nil || *f.Aggregate != p.PGAggregate.Bound || f.ValidateFor(f.Request, current, p.Origin.Epoch, f.RunnerPodName, f.RunnerRestartCount, uint64(f.Request.TargetVMMemoryBytes)) != nil {
		return fmt.Errorf("cleanup recovery changed retained finalization or current PG budget")
	}
	s := *p.Finalization
	hash, err := RequestDigest(f.Request)
	if err != nil || s.DispatchedBy == nil || s.DispatchedBy.Epoch > p.Origin.Epoch || s.DispatchedBy.Epoch < f.IssuerEpoch || s.Action != FinalizeBudget && s.Action != RecoverFinalization || s.Action == FinalizeBudget && s.DispatchedBy.Epoch != f.IssuerEpoch || s.TargetID != f.Request.Key.Instance.ComputeInstanceID {
		return fmt.Errorf("cleanup recovery lost exact original finalization owner")
	}
	original := Operation{Request: f.Request, RequestSHA256: hash, Origin: *s.DispatchedBy, AllocationPlan: c.AllocationPlan, AbortRequested: false, Steps: nil, Cleanup: nil, PriorBudgetBoundary: nil}
	if err := s.validate(original, len(original.actions())-1, s.Action); err != nil {
		return err
	}
	return nil
}

func cloneServiceCleanupRecovery(p *ServiceCleanupRecovery) *ServiceCleanupRecovery {
	if p == nil {
		return nil
	}
	n := *p
	if p.CacheBeforePG != nil {
		// 已验证值深拷贝；所有 Snapshot/Source 内嵌指针仍归当前持久头。
		raw, _ := json.Marshal(p.CacheBeforePG)
		var r budget.CacheAbortBeforePGReceipt
		if json.Unmarshal(raw, &r) == nil {
			n.CacheBeforePG = &r
		} else {
			n.CacheBeforePG = nil
		}
	}
	n.PGRejection = cloneServicePGRejection(p.PGRejection)
	var shared control.AdmissionResponse
	shared.Observed = p.Fence.Observed
	n.Fence.Observed = cloneAdmissionResponse(&shared).Observed
	shared.Observed = p.Current.Observed
	n.Current.Observed = cloneAdmissionResponse(&shared).Observed
	n.PGAggregate.Bootstrap.Limits.HugePools = append(n.PGAggregate.Bootstrap.Limits.HugePools[:0:0], p.PGAggregate.Bootstrap.Limits.HugePools...)
	if p.PGAggregate.Held != nil {
		h := *p.PGAggregate.Held
		h.HugePools = append(h.HugePools[:0:0], p.PGAggregate.Held.HugePools...)
		n.PGAggregate.Held = &h
	}
	if p.Finalization != nil {
		s := cloneStep(*p.Finalization)
		n.Finalization = &s
	}
	return &n
}

func (m Model) validateServiceCleanupRecovery() error {
	p := m.ServiceClosure.CleanupRecovery
	if p == nil {
		return nil
	}
	c := m.ServiceClosure
	if m.serviceClosureVersion() != 18 || m.Active == nil || c.Pending() || p.RecordedSequence > m.Sequence || p.Origin.Epoch > m.Owner.Epoch || p.Origin.Epoch == m.Owner.Epoch && p.Origin != m.Owner || p.Incarnation != m.Incarnation || p.OperationSHA256 != c.OperationSHA256 || !reflect.DeepEqual(p.PGRejection, c.PGRejection) || m.ResourceIdentity == nil || p.PGAggregate.Identity != *m.ResourceIdentity {
		return fmt.Errorf("cleanup recovery lost current original closure or owner")
	}
	_, _, closed, _ := c.Selection()
	at := c.RecordedSequence
	if c.Continuation != nil {
		at = c.Continuation.RecordedSequence
	}
	if p.Closed != closed || p.ClosedSequence != at || p.Kind != "actual" && (m.BudgetHeld == nil || !reflect.DeepEqual(p.Finalization, &m.BudgetHeld.Finalization)) {
		return fmt.Errorf("cleanup recovery replaced original retained budget or closure")
	}
	return p.validate(*m.Active)
}

// 只有显式管理恢复可保存此只读证明；普通Run不会自行选择恢复/开放。
// 同一UID/RV CAS固定完整原操作摘要、原资源来源、当前关闭和原预算。失败
// 保留输入；丢回复后重读原Proof，不重新结算数值或改原Cleanup的phase。
func (m Model) RecordServiceCleanupRecovery(actor Owner, selector string, fence control.FenceResponse, current control.SharedCostResponse, root budget.RootAggregate) (Model, error) {
	return m.recordServiceCleanupRecovery(actor, selector, fence, current, root, nil)
}

func (m Model) recordServiceCleanupRecovery(actor Owner, selector string, fence control.FenceResponse, current control.SharedCostResponse, root budget.RootAggregate, cache *budget.CacheAbortBeforePGReceipt) (Model, error) {
	if err := m.Validate(); err != nil {
		return m, err
	}
	c := m.ServiceClosure
	if c == nil || m.serviceClosureVersion() != 18 || c.Pending() || c.CleanupRecovery != nil || c.Rearm != nil || c.Reopen != nil || m.Active == nil || m.Active.Cleanup == nil {
		return m, fmt.Errorf("cleanup recovery requires confirmed unchanged original cancellation closure")
	}
	_, _, closed, selected := c.Selection()
	if selector != selected {
		return m, fmt.Errorf("cleanup recovery selector differs from original latest closure")
	}
	next, err := m.next(actor)
	if err != nil {
		return m, err
	}
	at := c.RecordedSequence
	if c.Continuation != nil {
		at = c.Continuation.RecordedSequence
	}
	kind, actual := decodeCleanupCommand(*m.Active.Cleanup)
	if (kind == "actual" && actual.ProtocolVersion == 3) != (cache != nil) {
		return m, fmt.Errorf("before-PG service recovery requires original actual execution receipt")
	}
	p := &ServiceCleanupRecovery{Origin: actor, RecordedSequence: next.Sequence, Incarnation: m.Incarnation, OperationSHA256: c.OperationSHA256, Kind: kind, Closed: closed, ClosedSequence: at, Fence: fence, Current: current, PGAggregate: root, Finalization: nil, PGRejection: cloneServicePGRejection(c.PGRejection)}
	p.CacheBeforePG = cache
	if p.Kind != "actual" && m.BudgetHeld != nil {
		s := cloneStep(m.BudgetHeld.Finalization)
		p.Finalization = &s
	}
	next.ServiceClosure.CleanupRecovery = cloneServiceCleanupRecovery(p)
	return next, next.Validate()
}

// 独立关闭后的恢复仍保存原 Cleanup Unknown，不伪造取消完成。这里只接受
// 生产读者重新认证的原完整实际回执；后续服务开放沿原独立生命周期 WAL。
func (m Model) RecordCacheAbortBeforePGServiceCleanupRecovery(actor Owner, selector string, r budget.CacheAbortBeforePGReceipt) (Model, error) {
	return m.recordServiceCleanupRecovery(actor, selector, r.Fence, r.Shared, r.PGAggregate, &r)
}

func (s *Store) RecordCacheAbortBeforePGServiceCleanupRecovery(ctx context.Context, snapshot *Snapshot, actor Owner, selector string, r budget.CacheAbortBeforePGReceipt) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	if !snapshot.Dispatchable() {
		return nil, fmt.Errorf("before-PG cleanup recovery requires original running VM")
	}
	next, err := snapshot.model.RecordCacheAbortBeforePGServiceCleanupRecovery(actor, selector, r)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}

func (s *Store) RecordServiceCleanupRecovery(ctx context.Context, snapshot *Snapshot, actor Owner, selector string, fence control.FenceResponse, current control.SharedCostResponse, root budget.RootAggregate) (*Snapshot, error) {
	if err := s.checked(snapshot); err != nil {
		return nil, err
	}
	if !snapshot.Dispatchable() {
		return nil, fmt.Errorf("cleanup recovery requires original running VM")
	}
	next, err := snapshot.model.RecordServiceCleanupRecovery(actor, selector, fence, current, root)
	if err != nil {
		return nil, err
	}
	return s.apply(ctx, snapshot, next)
}

func (p *ServiceCleanupRecovery) UnmarshalJSON(raw []byte) error {
	type plain ServiceCleanupRecovery
	var next plain
	if err := control.UnmarshalObjectBounded(raw, &next, MaxRawBytes/4, 16384); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if _, has := fields["cache_before_pg"]; has && next.CacheBeforePG == nil {
		return fmt.Errorf("before-PG recovery evidence must be explicit and nonnull")
	}
	*p = ServiceCleanupRecovery(next)
	return nil
}

func (p *RecoveredCapacityOrigin) UnmarshalJSON(raw []byte) error {
	type plain RecoveredCapacityOrigin
	var next plain
	if err := control.UnmarshalObjectBounded(raw, &next, MaxRawBytes/2, 16384); err != nil {
		return err
	}
	*p = RecoveredCapacityOrigin(next)
	return nil
}
