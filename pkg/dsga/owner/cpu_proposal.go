package owner

import (
	"slices"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
)

// 由原 Owner 串行取得当次 demandScope、originalCPUPoint 及已采纳的窗口。
// authority 必须独立复核，不能从 selection、日志回调或 VM 标签推导。
type cpuProposalContext struct {
	selection runtimeselection.Selection
	applied   runtimeselection.Status
	authority runtimeselection.CPUAuthority
	vm        *vmv1.VirtualMachine
	scope     cpuScope
	sequence  control.Uint64
	config    cpureader.DemandConfig
	poll      time.Duration
	window    cpureader.DemandWindow
}

// 仅接收原 UsageBetween 区间及同一轮 Evaluate 前的窗口副本和返回值。
// windowStart 是同向连续窗口首个区间的前一次读数开始时间。三个时间均取
// Owner 本地读数边界，不能由诊断日志、窗口长度或 Runner 时钟补齐。
type cpuProposalEvidence struct {
	scope              cpuScope
	sequence           control.Uint64
	windowStart        time.Time
	windowPeak         uint64
	started, completed time.Time
	before             cpureader.DemandWindow
	interval           cpureader.UsageInterval
	signal             cpureader.DemandSignal
}

// proposeCPU 只返回相邻合格档的毫核值。无建议时返回 (0, false)。
// 不消费证据、不改变冷却或预算。接线时仍须在原单写者内确认选主、日志、
// 无待决动作和去重条件，失去授权即中断采样窗口。结果不可当作执行凭证。
func proposeCPU(now time.Time, current cpuProposalContext, evidence cpuProposalEvidence) (uint32, bool) {
	if !current.authority.Active {
		return 0, false
	}
	target, ok := reviewTarget(now, current, evidence)
	if !ok || current.selection.CheckAutomaticCPUTarget(now, current.applied, current.authority, current.vm, evidence.interval.Current, target) != nil {
		return 0, false
	}
	return target, true
}

// reviewTarget only calculates a candidate. A matching independent
// authority is still required before issuing a proposal.
func reviewTarget(now time.Time, current cpuProposalContext, evidence cpuProposalEvidence) (uint32, bool) {
	s, scope, c := current.selection, current.scope, current.config
	if s.CPU == nil || s.CPU.Mode != runtimeselection.CPUAutomatic || !s.CPU.AutomaticConfirmed ||
		current.vm == nil || c.Validate() != nil ||
		scope.epoch == 0 || scope.instance != s.Instance || scope.generation != s.Generation ||
		scope.digest != current.applied.AppliedSHA256 || scope != evidence.scope ||
		current.sequence == 0 || current.sequence != evidence.sequence {
		return 0, false
	}
	// 与 newCPUMonitor 和 accept 采用同一采样时限，包含异步取回的等待时间。
	read := time.Duration(c.MaximumReadSeconds) * time.Second
	interval := time.Duration(c.SampleIntervalSeconds) * time.Second
	if current.poll <= 0 || current.poll > interval ||
		interval+2*read+current.poll > time.Duration(c.MaximumSampleGapSeconds)*time.Second ||
		now.IsZero() || evidence.windowStart.IsZero() || evidence.windowStart.After(evidence.started) ||
		evidence.started.IsZero() || !evidence.completed.After(evidence.started) ||
		evidence.completed.After(now) || evidence.completed.Sub(evidence.started) > read ||
		now.Sub(evidence.started) > read+current.poll {
		return 0, false
	}

	// 用值副本复核完整信号和求值后的窗口。即使同一代次，后续读数、重置或
	// 冷却中的旧信号也不能复用。触发信号的本轮本身会开始冷却。
	signal, err := evidence.before.Evaluate(c, evidence.interval)
	if err != nil || signal != evidence.signal || evidence.before != current.window ||
		evidence.windowPeak < signal.WindowCostMillicores() {
		return 0, false
	}
	grid := s.CPU.QualifiedMillicores
	i, found := slices.BinarySearch(grid, signal.QuotaMillicores)
	if !found {
		return 0, false
	}
	var target uint32
	switch signal.Kind {
	case cpureader.DemandHigh:
		if i+1 >= len(grid) {
			return 0, false
		}
		target = grid[i+1]
	case cpureader.DemandLow:
		if i == 0 {
			return 0, false
		}
		target = grid[i-1]
		// 以整个连续低负载窗口的实测上界加等待成本判断下一档。仅看最后一区间可能
		// 导致反复升降，按两档容量比例一律禁止又会让空闲实例无法缩容。
		grow := uint64(target) * uint64(c.GrowThresholdPermille)
		if evidence.windowPeak >= uint64(target) || evidence.windowPeak*1000 >= grow {
			return 0, false
		}
	default:
		return 0, false
	}
	if s.CheckCPUObservation(now, current.applied, current.vm, evidence.interval.Current, target) != nil {
		return 0, false
	}
	issued := time.Unix(int64(s.CPU.IssuedAtUnix), 0)
	if evidence.windowStart.Before(issued) || evidence.completed.Sub(evidence.windowStart) < time.Duration(signal.WindowMillis)*time.Millisecond {
		return 0, false
	}
	return target, true
}

// CPUReview is a transient, operator-only evaluation. It contains neither
// credentials nor execution authority. Never read it back as an instruction.
type CPUReview struct {
	// Operator-only result of the independent check for this observation.
	// This is neither a persisted action nor a resource change.
	OriginalApprovalConfirmed bool           `json:"original_approval_confirmed"`
	SelectionSHA256           string         `json:"selection_sha256"`
	JournalSequence           control.Uint64 `json:"journal_sequence"`
	ObservedAt                time.Time      `json:"observed_at"`
	ObservationSHA256         string         `json:"observation_sha256"`
	CurrentMillicores         uint32         `json:"current_millicores"`
	CandidateMillicores       uint32         `json:"candidate_millicores"`
}

func (m *cpuMonitor) reviewCPU(now time.Time, w *PGWorker, e *cpuProposalEvidence) *CPUReview {
	if w.appliedCPU == nil || e == nil {
		return nil
	}
	scope, ok := w.demandScope()
	if !ok || scope != m.scope {
		return nil
	}
	return m.reviewEvidence(now, *w.appliedCPU, *w.runtimeStatus, *e)
}

func (m *cpuMonitor) reviewEvidence(now time.Time, selected runtimeselection.Selection, status runtimeselection.Status, e cpuProposalEvidence) *CPUReview {
	p := m.previous
	if p == nil || p.vm == nil || p.scope != m.scope || p.generation != p.vm.Generation ||
		p.started != e.started || p.completed != e.completed || m.invalidated {
		return nil
	}
	current := cpuProposalContext{selection: selected, applied: status, vm: p.vm, scope: m.scope,
		sequence: p.sequence, config: m.config, poll: m.poll, window: m.window}
	target, ok := reviewTarget(now, current, e)
	if !ok {
		return nil
	}
	confirmed := false
	if p.approvalUID != "" && !p.approvalMissing {
		current.authority = p.authority
		approved, ok := proposeCPU(now, current, e)
		confirmed = ok && approved == target
	}
	return &CPUReview{OriginalApprovalConfirmed: confirmed, SelectionSHA256: m.scope.digest, JournalSequence: p.sequence, ObservedAt: p.completed.UTC(),
		ObservationSHA256: e.signal.ObservationSHA256, CurrentMillicores: e.signal.QuotaMillicores, CandidateMillicores: target}
}
