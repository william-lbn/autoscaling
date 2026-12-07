package journal

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

const MaxPlan2AbortObservationBytes = 256 * 1024

const plan2AbortBeforePGObservationVersion uint32 = 2

const plan2AbortBeforePGScope = "original-plan2-abort-before-pg-retained-peak-observation-v2"

// Plan2AbortBeforePGFacts 只能由原 Owner 的认证读者提供。RootBefore/After 是
// 同原 Root 全域 pending 检查前后两次只读观察，不借迁移观察授予迁移许可。
// 本结构只校验事实关系，不能认证网络来源，不能代替 Session/Lease 或最终 CAS。
// Root 的 ResourceSourceSHA256 与 PAN 的 SourceSHA256 属于各自原来源域，
// 不能为了让摘要相等把其中一域投影成另一域。
type Plan2AbortBeforePGFacts struct {
	RootBefore resourceguard.MigrationIdleReadback `json:"root_before"`
	RootView   resourceguard.View                  `json:"root_view"`
	Process    resourceguard.ProcessIdentity       `json:"process"`
	Peak       resourceguard.NormalQuotaEvidence   `json:"peak"`
	Fence      control.FenceResponse               `json:"fence"`
	Provider   control.ProviderCostResponse        `json:"provider"`
	LFC        control.LFCAllocationResponse       `json:"lfc"`
	RootAfter  resourceguard.MigrationIdleReadback `json:"root_after"`
}

// Plan2AbortBeforePGObservation 是基础只读合同，不是取消完成或释放回执。
// 原 Plan、原步骤字节和新观察都保留；原 target 不改成实际 old-SB/LFC0。
// 本增量没有加入 Model/Operation/Root/CapacityHeld wire，也没有生产消费者。
// 后续完整取消必须另接原 Root actual-cancel、Cleanup、CapacityHeld 与预算来源；
// 不能拿本对象跳过现有 ReconciledAbortCommand 对 Plan2 的拒绝。
type Plan2AbortBeforePGObservation struct {
	ProtocolVersion       uint32                  `json:"protocol_version"`
	Scope                 string                  `json:"scope"`
	Owner                 Owner                   `json:"owner"`
	ModelSequence         control.Uint64          `json:"model_sequence"`
	ModelSHA256           string                  `json:"model_sha256"`
	AllocationPlanSHA256  string                  `json:"allocation_plan_sha256"`
	Plan                  budget.AllocationPlan   `json:"plan"`
	PrepareStep           Step                    `json:"prepare_step"`
	Prepared              budget.Prepared         `json:"prepared"`
	PreparedSHA256        string                  `json:"prepared_sha256"`
	PeakStep              Step                    `json:"peak_step"`
	StoppedLFCStep        Step                    `json:"stopped_lfc_step"`
	ObservedBuffers       uint32                  `json:"observed_buffers"`
	ObservedLFCBytes      control.Uint64          `json:"observed_lfc_bytes"`
	RetainedRootAggregate budget.RootAggregate    `json:"retained_root_aggregate"`
	Facts                 Plan2AbortBeforePGFacts `json:"facts"`
	OperationCompleted    bool                    `json:"operation_completed"`
	NormalReleasePermit   bool                    `json:"normal_release_permit"`
	VMShrinkPermit        bool                    `json:"vm_shrink_permit"`
	HostReleasePermit     bool                    `json:"host_release_permit"`
	AdmissionOpenPermit   bool                    `json:"admission_open_permit"`
}

func plan2AbortModelDigest(m Model) (string, error) {
	raw, err := json.Marshal(m)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(append([]byte("neon-dsga-plan2-abort-model-v1\x00"), raw...))
	return hex.EncodeToString(sum[:]), nil
}

// 原持续业务可改变 current/RSS；这些瞬时值不是稳定引用或预算信用。
// 每个完整观察先独立 Validate，再比较全部耐久字段，不忽略任何原来源轴。
func plan2AbortRootStable(a, b resourceguard.MigrationIdleReadback) bool {
	if a.Validate() != nil || b.Validate() != nil {
		return false
	}
	a.Actual, b.Actual = resourceguard.Evidence{}, resourceguard.Evidence{}
	a.RootJournalSHA256, b.RootJournalSHA256 = "", ""
	return reflect.DeepEqual(a, b)
}

func completedPlan2AbortStep(s Step) bool {
	return s.Phase == Settled && s.Observation != nil && s.Observation.Result == Completed
}

// 只读消费同一原写前命令及完成事实，不能从 Root cap 存在反推预算已经支付。
// Prepared 的目标 Limits 与独立已支付 PeakLimits 各用原 MatchAllocationPlan
// 核验；它们不是可互换的数值。Outside UID 仅在原创建完成后出现，除该引用外
// 其它字段必须全等，不能归一化丢弃原资格、Root、Runner、预算或 PG 快照。
func plan2AbortPaidSource(p *budget.AllocationPlan, s Step) (budget.Prepared, string, error) {
	var zero budget.Prepared
	if p == nil || p.ProtocolVersion != 2 || p.Validate() != nil || s.Action != PrepareBudget || s.Ordinal != 1 ||
		!completedPlan2AbortStep(s) || s.DispatchedBy == nil || s.DispatchedBy.Validate() != nil || s.DispatchedBy.Epoch != p.Request.Key.IssuerEpoch {
		return zero, "", fmt.Errorf("partial cache abort lacks original paid PrepareBudget step")
	}
	requestHash, err := RequestDigest(p.Request)
	if err != nil || s.validate(Operation{Request: p.Request, RequestSHA256: requestHash, Origin: *s.DispatchedBy}, 1, PrepareBudget) != nil ||
		s.TargetID != p.Request.Key.Instance.ComputeInstanceID {
		return zero, "", fmt.Errorf("partial cache abort prepare bytes or original dispatch binding changed")
	}
	var command budget.PrepareCommand
	var prepared budget.Prepared
	if json.Unmarshal(s.Command, &command) != nil || command.Validate() != nil || command.Qualification != p.Transition.Base ||
		command.Prepared.MatchAllocationPlan(*p) != nil || json.Unmarshal(s.Observation.Data, &prepared) != nil ||
		prepared.ValidateFor(p.Request, p.Resource) != nil || prepared.MatchAllocationPlan(*p) != nil {
		return zero, "", fmt.Errorf("partial cache abort has no complete prepared commitment for the original Plan/Base")
	}
	rootHash, err := budget.RootDigest(p.NormalOrigin.Before)
	if err != nil || command.RootSHA256 != rootHash {
		return zero, "", fmt.Errorf("partial cache abort preparation changed the original pre-peak Root")
	}
	if prepared.OutsideClaim == nil || prepared.OutsideClaim.Validate() != nil || prepared.OutsideClaim.Name != command.OutsideName {
		return zero, "", fmt.Errorf("partial cache abort lost the original completed Outside Name/UID")
	}
	beforeCreate := prepared
	beforeCreate.OutsideClaim = nil
	if !reflect.DeepEqual(beforeCreate, command.Prepared) {
		return zero, "", fmt.Errorf("partial cache abort preparation changed fields beyond the completed Outside reference")
	}
	// 与原 Cleanup/Finalization 的 PreparedSHA256 一样：摘要指向 Observation.Data
	// 原字节，不重编码结构，也不混用 Model/Plan/native context 的域分离摘要。
	sum := sha256.Sum256(s.Observation.Data)
	return prepared, hex.EncodeToString(sum[:]), nil
}

// ObservePlan2AbortBeforePG 限定最小真实边界：同一原 Owner 的 Grow，原峰值
// 与 LFC0 已耐久完成，PG 从未派发。其它部分 PG、跨 Owner、旧未知、已有
// Cleanup/服务关闭/迁移均拒绝，调用方继续保留原峰值，不据错误创建替代取消。
// 本方法没有网络、写入、fsync、恢复、命令派发、账本修改或资格发布。
func (m Model) ObservePlan2AbortBeforePG(actor Owner, f Plan2AbortBeforePGFacts) (Plan2AbortBeforePGObservation, error) {
	var zero Plan2AbortBeforePGObservation
	if m.Validate() != nil || actor.Validate() != nil || m.Owner != actor || m.Active == nil ||
		m.Migration != nil || m.ServiceClosure != nil || m.ResourceIdentity == nil || m.PGInstance == nil {
		return zero, fmt.Errorf("partial cache abort observation needs the unchanged original live journal")
	}
	op := m.Active
	p := op.AllocationPlan
	if p == nil || p.ProtocolVersion != 2 || p.Validate() != nil || op.Origin != actor || !op.AbortRequested ||
		op.Cleanup != nil || op.Request.Kind != control.Grow || p.Resource != *m.ResourceIdentity ||
		op.Request.Key.Instance != *m.PGInstance || p.Request != op.Request || p.Request.Key.IssuerEpoch != actor.Epoch {
		return zero, fmt.Errorf("partial cache abort observation is limited to the original cancelled Plan2 grow")
	}
	var prepare, peak, stopped *Step
	seenPG := false
	for i := range op.Steps {
		s := &op.Steps[i]
		if s.Phase == Unconfirmed {
			return zero, resourceguard.ErrUnknown
		}
		if s.Action == ResizePG {
			seenPG = true
		}
		if seenPG {
			if s.Phase != Planned {
				return zero, fmt.Errorf("partial cache abort observation cannot cross any PG or later dispatch")
			}
			continue
		}
		if !completedPlan2AbortStep(*s) || s.DispatchedBy == nil || *s.DispatchedBy != actor {
			return zero, fmt.Errorf("partial cache abort predecessor is not original durable completion")
		}
		if s.Action == PrepareBudget {
			prepare = s
		}
		if s.Action == ReserveCacheNormal {
			peak = s
		}
		if s.Action == RepartitionLFCBefore {
			stopped = s
		}
	}
	if !seenPG || prepare == nil || peak == nil || stopped == nil || prepare.Ordinal >= peak.Ordinal || peak.Ordinal >= stopped.Ordinal {
		return zero, fmt.Errorf("partial cache abort lost original peak/LFC/PG step order")
	}
	prepared, preparedHash, err := plan2AbortPaidSource(p, *prepare)
	if err != nil {
		return zero, err
	}
	envelope, err := op.NormalCacheCommand(*peak)
	if err != nil || envelope.Phase != "cache-reserve-peak" {
		return zero, fmt.Errorf("partial cache abort lost original peak command")
	}
	var savedPeak resourceguard.NormalQuotaEvidence
	if json.Unmarshal(peak.Observation.Data, &savedPeak) != nil || p.MatchNormalQuota(envelope, savedPeak) != nil ||
		p.MatchNormalQuota(envelope, f.Peak) != nil || !reflect.DeepEqual(savedPeak.CacheQuota, f.Peak.CacheQuota) {
		return zero, fmt.Errorf("partial cache abort lost original peak Source, leaf identities or caps")
	}
	stop, err := op.LFCCommand(*stopped)
	var savedStop CacheAllocationAudit
	if err != nil || json.Unmarshal(stopped.Observation.Data, &savedStop) != nil ||
		!savedStop.Response.SynchronousExitFor(stop) || !f.LFC.SynchronousExitFor(stop) ||
		!reflect.DeepEqual(savedStop.Response.Observed, f.LFC.Observed) {
		return zero, fmt.Errorf("partial cache abort original LFC0 or old I/O remains unknown")
	}
	if f.Fence.ValidateFor(control.FenceRequest{ProtocolVersion: 1, Instance: p.Request.Key.Instance, IssuerEpoch: actor.Epoch}, p.Request.Key.Instance) != nil ||
		f.Fence.Disposition != control.Fenced || !reflect.DeepEqual(f.Fence.Observed, p.NormalOrigin.Fence.Observed) ||
		f.Provider.ValidateFor(p.Request.Key.Instance) != nil || !reflect.DeepEqual(f.Provider, p.NormalOrigin.Provider) {
		return zero, fmt.Errorf("partial cache abort PG/provider changed from the original unexecuted baseline")
	}
	v := f.RootView
	limits, err := v.ConfirmedLimits()
	if err != nil || v.NormalQuotaProtocolVersion != 3 || v.ArrayAuthorityProtocolVersion != 1 ||
		v.Identity != p.Resource || v.IssuerFloorEpoch != actor.Epoch || !reflect.DeepEqual(limits, p.Transition.PeakLimits) ||
		v.Held == nil || v.Original == nil || !v.Applied || !reflect.DeepEqual(*v.Held, envelope.Command) ||
		!reflect.DeepEqual(*v.Original, envelope.Command) || v.Birth == nil || f.Process.Validate() != nil ||
		f.Process != *v.Birth || f.Process != p.NormalOrigin.Before.Birth ||
		!reflect.DeepEqual(v.Bootstrap, p.NormalOrigin.Before.Bootstrap) {
		return zero, fmt.Errorf("partial cache abort must retain the exact original Root peak and process")
	}
	aggregate, err := budget.RootAggregateFromView(v)
	if err != nil {
		return zero, fmt.Errorf("partial cache abort current Root aggregate is unavailable: %w", err)
	}
	if !plan2AbortRootStable(f.RootBefore, f.RootAfter) {
		return zero, fmt.Errorf("partial cache abort Root durable history changed or has pending domains")
	}
	for _, root := range []resourceguard.MigrationIdleReadback{f.RootBefore, f.RootAfter} {
		if root.Identity != p.Resource || root.IssuerFloorEpoch != actor.Epoch || root.BudgetCommitmentID != p.Request.BudgetCommitmentID ||
			root.ResourceRevision != envelope.Command.Revision || root.Birth != f.Process || root.NormalQuotaProtocolVersion != 3 ||
			root.PGBootID != p.Request.Key.Instance.PGBootID || root.ArrayMappingGeneration != f.Peak.CacheQuota.MappingGeneration ||
			!reflect.DeepEqual(root.Limits, p.Transition.PeakLimits) || !root.Actual.CgroupPopulated || root.GuestPagePoolStage != nil {
			return zero, fmt.Errorf("partial cache abort full Root witness differs from the retained zero-pool peak")
		}
	}
	modelHash, err := plan2AbortModelDigest(m)
	if err != nil {
		return zero, err
	}
	planHash, err := p.SHA256()
	if err != nil {
		return zero, err
	}
	out := Plan2AbortBeforePGObservation{ProtocolVersion: plan2AbortBeforePGObservationVersion, Scope: plan2AbortBeforePGScope, Owner: actor,
		ModelSequence: m.Sequence, ModelSHA256: modelHash, AllocationPlanSHA256: planHash, Plan: *p,
		PrepareStep: *prepare, Prepared: prepared, PreparedSHA256: preparedHash,
		PeakStep: *peak, StoppedLFCStep: *stopped, ObservedBuffers: f.Fence.Observed.HighBuffers,
		ObservedLFCBytes: f.LFC.Observed.SharedLimitBytes, RetainedRootAggregate: aggregate, Facts: f}
	// 深拷贝所有原字节与 slice/pointer；返回值的修改不能改写账本/调用方事实。
	raw, err := json.Marshal(out)
	if err != nil || len(raw) > MaxPlan2AbortObservationBytes {
		return zero, fmt.Errorf("partial cache abort observation exceeds its independent byte bound")
	}
	type plain Plan2AbortBeforePGObservation
	var frozen plain
	if err = json.Unmarshal(raw, &frozen); err != nil {
		return zero, err
	}
	return Plan2AbortBeforePGObservation(frozen), nil
}

// ValidateFor 重新绑定完整原 Model 和全部原事实，不按一个摘要直接清账。
// 成功仍不是来源认证、CAS 成功、租约续期、取消完成或任何释放许可。
func (o Plan2AbortBeforePGObservation) ValidateFor(m Model, actor Owner) error {
	expected, err := m.ObservePlan2AbortBeforePG(actor, o.Facts)
	if err != nil || !reflect.DeepEqual(expected, o) {
		return fmt.Errorf("partial cache abort observation changed original journal, facts or retained responsibility")
	}
	return nil
}

// DecodePlan2AbortBeforePGObservation 是原始 wire 的有界入口，调用者必须在
// HTTP/文件读取上同样限流。直接调用原严格方法，使外围空白也计入字节上限；
// encoding/json 调用 UnmarshalJSON 前会移除外围空白，类型方法不能看到这些字节。
// 这里不重编码原始事实，不改变 v2 形状，也不增加任何执行或释放权限。
func DecodePlan2AbortBeforePGObservation(raw []byte) (Plan2AbortBeforePGObservation, error) {
	var value Plan2AbortBeforePGObservation
	if err := value.UnmarshalJSON(raw); err != nil {
		return Plan2AbortBeforePGObservation{}, err
	}
	return value, nil
}

// UnmarshalJSON 保持嵌入对象的严格 v2 合同。它只对 encoding/json 交付的
// 对象字节负责；独立 wire 必须从 DecodePlan2AbortBeforePGObservation 进入。
func (o *Plan2AbortBeforePGObservation) UnmarshalJSON(raw []byte) error {
	type plain Plan2AbortBeforePGObservation
	var value plain
	if err := control.UnmarshalObjectBounded(raw, &value, MaxPlan2AbortObservationBytes, 16384); err != nil {
		return err
	}
	if value.ProtocolVersion != plan2AbortBeforePGObservationVersion || value.Scope != plan2AbortBeforePGScope || value.OperationCompleted ||
		value.NormalReleasePermit || value.VMShrinkPermit || value.HostReleasePermit || value.AdmissionOpenPermit {
		return fmt.Errorf("partial cache abort observation cannot become completion, admission or release")
	}
	prepared, preparedHash, err := plan2AbortPaidSource(&value.Plan, value.PrepareStep)
	if err != nil || preparedHash != value.PreparedSHA256 || !reflect.DeepEqual(prepared, value.Prepared) {
		return fmt.Errorf("partial cache abort observation lost its original paid preparation")
	}
	*o = Plan2AbortBeforePGObservation(value)
	return nil
}
