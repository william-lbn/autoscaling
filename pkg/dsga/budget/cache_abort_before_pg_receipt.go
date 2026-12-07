package budget

import (
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

// 紧凑执行回执绑定原 Cleanup 外层 SHA；不再复制整份大 Command。
// Root 是实际执行/查询回执，PGAggregate 必须来自实际确认的 Root View。
type CacheAbortBeforePGReceipt struct {
	ProtocolVersion uint32                            `json:"protocol_version"`
	Scope           string                            `json:"scope"`
	CommandSHA256   string                            `json:"command_sha256"`
	Query           bool                              `json:"query"`
	ResourceEpoch   control.Uint64                    `json:"resource_issuer_epoch"`
	Root            resourceguard.NormalQuotaEvidence `json:"root"`
	PGAggregate     RootAggregate                     `json:"pg_aggregate"`
	Fence           control.FenceResponse             `json:"issuer_fence"`
	Shared          control.SharedCostResponse        `json:"shared"`
	Provider        control.ProviderCostResponse      `json:"provider"`
	LFC             control.LFCAllocationResponse     `json:"lfc"`
}

func (v *CacheAbortBeforePGReceipt) UnmarshalJSON(raw []byte) error {
	type plain CacheAbortBeforePGReceipt
	var value plain
	if err := control.UnmarshalObjectBounded(raw, &value, 32<<10, 2048); err != nil {
		return err
	}
	*v = CacheAbortBeforePGReceipt(value)
	return nil
}

// 明确允许单调推进的原 fence，以及保持或关闭准入；其余字段完整等值。
// 这不是 raw-body hash 归一化，更不允许把新开门/新 PG 代次混入取消。
func cacheAbortSnapshotAfter(before, after control.Snapshot, epoch control.Uint64) bool {
	if before.Validate() != nil || after.Validate() != nil || after.IssuerFloorEpoch != epoch || epoch < before.IssuerFloorEpoch ||
		after.AdmissionRevision < before.AdmissionRevision || after.AdmissionOpen && (!before.AdmissionOpen || after.AdmissionRevision != before.AdmissionRevision) ||
		before.AdmissionOpen && !after.AdmissionOpen && after.AdmissionRevision == before.AdmissionRevision {
		return false
	}
	before.IssuerFloorEpoch = after.IssuerFloorEpoch
	before.AdmissionOpen, before.AdmissionRevision = after.AdmissionOpen, after.AdmissionRevision
	return reflect.DeepEqual(before, after)
}

func (r CacheAbortBeforePGReceipt) ValidateFor(c ReconciledAbortCommand, commandSHA string, dispatchEpoch, maximumEpoch control.Uint64) error {
	return r.validateFor(c, commandSHA, dispatchEpoch, maximumEpoch, nil)
}

// 服务恢复的 fresh 审计与原 Cleanup 完成回执分开。selected 只能由生产
// Owner 从已有独立 ServiceReopen WAL 取得；该请求不来自 RPC 数字。本方法
// 不能用于 Record 原 Cleanup，原 ValidateFor 仍拒绝所有新增开门。
func (r CacheAbortBeforePGReceipt) ValidateForServiceBoundary(c ReconciledAbortCommand, commandSHA string, dispatchEpoch, maximumEpoch control.Uint64, selected control.AdmissionRequest) error {
	if !r.Query || selected.Validate() != nil || !selected.Open || selected.Instance != c.Capacity.Request.Key.Instance ||
		selected.ExpectedCapacityGeneration != c.Capacity.CapacityGeneration || selected.BudgetCommitmentID != c.Capacity.Request.BudgetCommitmentID ||
		selected.IssuerEpoch < dispatchEpoch || selected.IssuerEpoch > r.ResourceEpoch ||
		c.CacheBeforePG == nil || selected.Revision <= c.CacheBeforePG.Root.PGFence.Observed.AdmissionRevision {
		return fmt.Errorf("before-PG service audit requires exact independent original opening")
	}
	return r.validateFor(c, commandSHA, dispatchEpoch, maximumEpoch, &selected)
}

func (r CacheAbortBeforePGReceipt) validateFor(c ReconciledAbortCommand, commandSHA string, dispatchEpoch, maximumEpoch control.Uint64, selected *control.AdmissionRequest) error {
	x := c.CacheBeforePG
	if c.ProtocolVersion != 3 || c.ValidateFor(dispatchEpoch) != nil || x == nil || r.ProtocolVersion != 1 || r.Scope != CacheAbortBeforePGScope ||
		!unchangedDigest(commandSHA) || r.CommandSHA256 != commandSHA || r.ResourceEpoch < dispatchEpoch || r.ResourceEpoch > maximumEpoch ||
		!r.Query && r.ResourceEpoch != dispatchEpoch || c.MatchCacheAbortBeforePGRoot(r.Root) != nil {
		return fmt.Errorf("before-PG cancellation lacks original actual Root execution receipt")
	}
	expectedRoot, err := c.ExpectedCacheAbortRoot()
	if err != nil || !reflect.DeepEqual(r.PGAggregate, expectedRoot) || r.PGAggregate.Validate() != nil {
		return fmt.Errorf("before-PG cancellation actual Root differs from original intended retained budget")
	}
	instance := c.Capacity.Request.Key.Instance
	snapshotMatches := cacheAbortSnapshotAfter(x.Root.PGFence.Observed, r.Fence.Observed, r.ResourceEpoch)
	if selected != nil {
		before, after := x.Root.PGFence.Observed, r.Fence.Observed
		if selected.Revision != after.AdmissionRevision || selected.Open != after.AdmissionOpen || after.Validate() != nil ||
			after.IssuerFloorEpoch != r.ResourceEpoch || r.ResourceEpoch < before.IssuerFloorEpoch {
			return fmt.Errorf("before-PG service audit changed selected native admission")
		}
		before.IssuerFloorEpoch = after.IssuerFloorEpoch
		before.AdmissionOpen, before.AdmissionRevision = selected.Open, selected.Revision
		snapshotMatches = reflect.DeepEqual(before, after)
	}
	if r.Fence.ValidateFor(control.FenceRequest{ProtocolVersion: 1, Instance: instance, IssuerEpoch: r.ResourceEpoch}, instance) != nil ||
		r.Fence.Disposition != control.Fenced || r.Shared.ValidateFor(instance) != nil || r.Provider.ValidateFor(instance) != nil ||
		!r.Provider.Supported || r.Provider.Observed == nil || !reflect.DeepEqual(r.Shared.Observed, r.Fence.Observed) ||
		!reflect.DeepEqual(*r.Provider.Observed, r.Fence.Observed) ||
		!snapshotMatches ||
		!reflect.DeepEqual(r.Provider.Cost, x.Root.CacheQuota.Provider.Cost) ||
		c.Capacity.ValidateCurrent(r.Shared, r.ResourceEpoch, c.Capacity.VMMemoryBytes) != nil {
		return fmt.Errorf("before-PG cancellation native state crossed original PG/Provider capacity")
	}
	if !r.LFC.SynchronousExitFor(x.Root.CacheQuota.LFCRequest) || r.LFC.Observed.IssuerFloorEpoch != r.ResourceEpoch ||
		r.LFC.Observed.CapacityGeneration != c.Capacity.CapacityGeneration ||
		r.LFC.Observed.LFCGeneration != x.Root.CacheQuota.LFCObserved.Observed.LFCGeneration ||
		r.LFC.Observed.LFCSequence != x.Root.CacheQuota.LFCObserved.Observed.LFCSequence {
		return fmt.Errorf("before-PG cancellation original LFC0/I/O remains unknown or superseded")
	}
	return nil
}

// MatchCacheAbortBeforePGRoot 只校验原取消阶段的真实 Root 回执。恢复入口仍
// 须另外核原 Model/Cleanup、当前 PG/VM/claims 和最终 CAS；此函数不派发动作，
// 也不把预期 After 或普通 View 当作已完成的五阶段原 WAL。
func (c ReconciledAbortCommand) MatchCacheAbortBeforePGRoot(e resourceguard.NormalQuotaEvidence) error {
	x := c.CacheBeforePG
	if c.ProtocolVersion != 3 || x == nil || c.ValidateFor(c.Capacity.IssuerEpoch) != nil ||
		e.ValidateFor(x.Root) != nil || e.CacheQuota == nil || x.Peak.CacheQuota == nil {
		return fmt.Errorf("before-PG cancellation lacks original completed Root WAL evidence")
	}
	expected := *x.Peak.CacheQuota
	expected.PrivateMemoryMaxBytes = expected.PrivateBaseFloorBytes
	if !reflect.DeepEqual(expected, *e.CacheQuota) {
		return fmt.Errorf("before-PG cancellation changed Source/leaf/mapping/arrays/force/counter responsibility")
	}
	return nil
}
