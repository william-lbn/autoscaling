package budget

import (
	"encoding/json"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

const CacheAbortBeforePGScope = "original-cache-before-pg-retain-parent-execution-v1"
const MaxCacheAbortBeforePGCommandBytes = 64 << 10

// 原 Cleanup 的写前执行上下文。Before 是已观察到的实际预算；Command3
// 的 Capacity 是纯推导的预期 After，只有实际 Root/Native 回执才可提交。
// 它不是并行预算，也不把预期状态当已发生的物理效果。
type CacheAbortBeforePGContext struct {
	ProtocolVersion uint32                            `json:"protocol_version"`
	Scope           string                            `json:"scope"`
	ModelSequence   control.Uint64                    `json:"model_sequence"`
	ModelSHA256     string                            `json:"model_sha256"`
	Before          ReconciledCapacity                `json:"before"`
	BeforeRoot      RootAggregate                     `json:"before_root"`
	PeakOrdinal     control.Uint64                    `json:"peak_ordinal"`
	Peak            resourceguard.NormalQuotaEvidence `json:"peak"`
	Root            resourceguard.NormalQuotaEnvelope `json:"root"`
}

func (v *CacheAbortBeforePGContext) UnmarshalJSON(raw []byte) error {
	type plain CacheAbortBeforePGContext
	var value plain
	if err := control.UnmarshalObjectBounded(raw, &value, MaxCacheAbortBeforePGCommandBytes, 16384); err != nil {
		return err
	}
	*v = CacheAbortBeforePGContext(value)
	return nil
}

// ExpectedCacheAbortRoot 只构造待实际回执匹配的预算来源，不是执行回执。
func (c ReconciledAbortCommand) ExpectedCacheAbortRoot() (RootAggregate, error) {
	if c.CacheBeforePG == nil || c.CacheBeforePG.BeforeRoot.Validate() != nil || c.CacheBeforePG.Root.Validate() != nil {
		return RootAggregate{}, fmt.Errorf("before-PG execution lost original Root context")
	}
	raw, err := json.Marshal(c.CacheBeforePG.BeforeRoot)
	if err != nil {
		return RootAggregate{}, err
	}
	var root RootAggregate
	if err = json.Unmarshal(raw, &root); err != nil {
		return RootAggregate{}, err
	}
	command := c.CacheBeforePG.Root.Command
	command.HugePools = append([]resourceguard.HugePool(nil), command.HugePools...)
	root.Held = &command
	root.Bound, err = root.derive()
	return root, err
}

func (c ReconciledAbortCommand) validateCacheBeforePG() error {
	p, x := c.AllocationPlan, c.CacheBeforePG
	if c.ProtocolVersion != 3 || p == nil || p.ProtocolVersion != 2 || p.Validate() != nil || p.NormalOrigin == nil ||
		x == nil || x.ProtocolVersion != 1 || x.Scope != CacheAbortBeforePGScope || x.ModelSequence == 0 || !unchangedDigest(x.ModelSHA256) ||
		x.Before.ProtocolVersion != 1 || x.Before.Validate() != nil || x.BeforeRoot.Validate() != nil || x.BeforeRoot.Held == nil || c.Admission != nil ||
		p.Request.Kind != control.Grow || x.Before.Request != p.Request || c.Capacity.Request != p.Request ||
		x.Before.IssuerEpoch != p.Request.Key.IssuerEpoch || x.Before.CapacityGeneration != p.Request.ExpectedCapacityGeneration ||
		x.Before.Buffers != p.NormalOrigin.Fence.Observed.HighBuffers || x.Before.InitialVM != nil || x.Before.VM.Request != p.Request ||
		x.Before.VM.PreparedSHA256 != c.PreparedSHA256 || x.Before.VMMemoryBytes != p.Request.TargetVMMemoryBytes {
		return fmt.Errorf("before-PG cancellation lacks complete original paid execution context")
	}
	// 首条实际取消只复用旧 normal zero-pool 物理族；不把 Huge provider、
	// 页池阶段或未闭合的 Huge inflight 投影到原 Source。所有域仍完整保留。
	if p.NormalOrigin.Provider.Cost == nil || p.NormalOrigin.Provider.Cost.MainIsHugetlb || p.NormalOrigin.Provider.Cost.HugetlbMainAndArraysUpperBytes != 0 {
		return fmt.Errorf("before-PG cancellation requires original normal provider family")
	}
	for _, pool := range x.BeforeRoot.Held.HugePools {
		if pool.Pages != 0 {
			return fmt.Errorf("before-PG cancellation cannot project a Guest Huge pool into normal Source")
		}
	}
	rootSHA, err := RootDigest(x.BeforeRoot)
	peak, peakErr := p.RootQuotaCommand(false)
	peakEnvelope, peakEnvelopeErr := p.ReserveNormalEnvelope(x.PeakOrdinal)
	if err != nil || peakErr != nil || x.Before.RootSHA256 != rootSHA || x.Before.PGAggregate != x.BeforeRoot.Bound ||
		peakEnvelopeErr != nil || p.MatchNormalQuota(peakEnvelope, x.Peak) != nil ||
		x.BeforeRoot.Identity != p.Resource || x.BeforeRoot.Birth != p.NormalOrigin.Before.Birth ||
		!reflect.DeepEqual(x.BeforeRoot.Bootstrap, p.NormalOrigin.Before.Bootstrap) || !reflect.DeepEqual(*x.BeforeRoot.Held, peak) ||
		!reflect.DeepEqual(AllocationRootLimits(x.BeforeRoot), p.Transition.PeakLimits) {
		return fmt.Errorf("before-PG cancellation changed the original complete Root peak")
	}
	v := x.Root
	planSHA, err := p.SHA256()
	if err != nil || v.Validate() != nil || v.Phase != resourceguard.CacheCancelBeforePGRetainParentPhase || v.PGRequest != p.Request ||
		v.CacheQuota == nil || v.CacheQuota.CancelPeak == nil || !reflect.DeepEqual(*v.CacheQuota.CancelPeak, peak) ||
		!reflect.DeepEqual(v.PGFence, p.NormalOrigin.Fence) || !reflect.DeepEqual(v.CacheQuota.Provider, p.NormalOrigin.Provider) ||
		v.CacheQuota.LFCRequest.AllocationPlanSHA256 != planSHA {
		return fmt.Errorf("before-PG cancellation changed original Root/native execution request")
	}
	after, err := c.ExpectedCacheAbortRoot()
	if err != nil {
		return err
	}
	expected := x.Before
	expected.PGAggregate = after.Bound
	expected.RootSHA256, err = RootDigest(after)
	if err != nil || !reflect.DeepEqual(expected, c.Capacity) {
		return fmt.Errorf("before-PG planned After cannot change actual SB/VM/Host/Outside/parent responsibility")
	}
	return nil
}

func NewCacheAbortBeforePGCommand(plan AllocationPlan, preparedSHA string, context CacheAbortBeforePGContext) (ReconciledAbortCommand, error) {
	copy := plan.Clone()
	context.ProtocolVersion, context.Scope = 1, CacheAbortBeforePGScope
	c := ReconciledAbortCommand{ProtocolVersion: 3, AllocationPlan: &copy, PreparedSHA256: preparedSHA,
		CacheBeforePG: &context}
	after, err := c.ExpectedCacheAbortRoot()
	if err != nil {
		return ReconciledAbortCommand{}, err
	}
	c.Capacity = context.Before
	c.Capacity.PGAggregate = after.Bound
	c.Capacity.RootSHA256, err = RootDigest(after)
	if err != nil || c.ValidateFor(context.Before.IssuerEpoch) != nil {
		return ReconciledAbortCommand{}, fmt.Errorf("invalid original before-PG cancellation command")
	}
	// 冻结全部嵌套 slice/pointer，调用者不能回写已构造的原执行意图。
	raw, err := json.Marshal(c)
	if err != nil || len(raw) > MaxCacheAbortBeforePGCommandBytes {
		return ReconciledAbortCommand{}, fmt.Errorf("before-PG cancellation command exceeds its independent bound")
	}
	var frozen ReconciledAbortCommand
	if err := json.Unmarshal(raw, &frozen); err != nil {
		return ReconciledAbortCommand{}, err
	}
	return frozen, nil
}
