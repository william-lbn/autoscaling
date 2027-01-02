package owner

import (
	"context"
	"errors"
	"fmt"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
)

// CPUDemandObservation is diagnostic evidence from one PG owner. It contains
// no mutation request, transition approval, target entitlement or cost credit.
// A reset invalidates every prior interval, including a previously low signal.
type CPUDemandObservation struct {
	Instance            control.Instance        `json:"instance"`
	Epoch               control.Uint64          `json:"issuer_epoch"`
	SelectionSHA256     string                  `json:"selection_sha256"`
	SelectionGeneration control.Uint64          `json:"selection_generation"`
	JournalSequence     control.Uint64          `json:"journal_sequence"`
	At                  time.Time               `json:"at"`
	Config              cpureader.DemandConfig  `json:"configuration"`
	Signal              *cpureader.DemandSignal `json:"signal,omitempty"`
	ResetReason         string                  `json:"reset_reason,omitempty"`
}

type cpuScope struct {
	instance          control.Instance
	epoch, generation control.Uint64
	digest            string
}

type cpuPoint struct {
	readFailure     string
	slot            *cpuApplySlot
	approvalUID     string
	authority       runtimeselection.CPUAuthority
	approvalMissing bool
	// Already returned by the post-read Owner journal check. No extra
	// VM GET, no client exposed to a downstream listener.
	vm                 *vmv1.VirtualMachine
	scope              cpuScope
	sequence           control.Uint64
	generation         int64
	sample             *cpureader.UsageSample
	started, completed time.Time
}

type cpuMonitor struct {
	enabled               bool
	outstanding           *cpuOutstanding
	slot                  *cpuApplySlot
	approvals             func(control.Uint64, string) runtimeselection.CPUCheck
	config                cpureader.DemandConfig
	budget                *CPUSamplingBudget
	turn                  *cpuSamplingTurn
	poll                  time.Duration
	observe               func(CPUDemandObservation)
	maxAge, interval, gap time.Duration
	pending               <-chan cpuPoint
	cancel                context.CancelFunc
	invalidated           bool
	scope                 cpuScope
	next                  time.Time
	previous              *cpuPoint
	window                cpureader.DemandWindow
	windowStart           time.Time
	windowPeak            uint64
	lastReset             string
}

func newCPUMonitor(o PGLoopOptions) (*cpuMonitor, error) {
	c := o.CPUDemand
	if o.ApplyCPU && (c == nil || o.CPUApprovals == nil || o.PollInterval >= time.Duration(c.MaximumReadSeconds)*time.Second) {
		return nil, fmt.Errorf("CPU actions require observation, independent approvals and time to recheck after polling")
	}
	if c == nil && o.ObserveCPUDemand == nil && o.CPUSamplingBudget == nil {
		return nil, nil
	}
	if c == nil || o.ObserveCPUDemand == nil || o.RuntimeSelection == nil || c.Validate() != nil ||
		o.CPUSamplingBudget == nil || o.CPUSamplingBudget.work == nil || o.CPUSamplingBudget.demand != *c ||
		o.PollInterval <= 0 || o.PollInterval > time.Duration(c.SampleIntervalSeconds)*time.Second ||
		time.Duration(c.MaximumSampleGapSeconds-c.SampleIntervalSeconds-2*c.MaximumReadSeconds)*time.Second < o.PollInterval {
		return nil, fmt.Errorf("CPU observation requires an explicit runtime selection, sampling cadence and shared budget")
	}
	return &cpuMonitor{enabled: o.ApplyCPU, config: *c, approvals: o.CPUApprovals, observe: o.ObserveCPUDemand, budget: o.CPUSamplingBudget, poll: o.PollInterval,
		maxAge:   time.Duration(c.MaximumReadSeconds)*time.Second + o.PollInterval,
		interval: time.Duration(c.SampleIntervalSeconds) * time.Second,
		gap:      time.Duration(c.MaximumSampleGapSeconds) * time.Second}, nil
}

// The existing owner loop alone reads client fences or changes the window.
// Delayed GETs must not hold up admission renewal or block a pending replay.
func (m *cpuMonitor) invalidate() {
	if m == nil {
		return
	}
	m.budget.withdraw(m.turn)
	if m.cancel != nil {
		m.cancel()
		m.invalidated = true
	}
	m.resetBaseline()
}

func (m *cpuMonitor) resetBaseline() {
	m.previous = nil
	m.resetTrend()
	m.window.ResetBaseline()
}

func (m *cpuMonitor) resetTrend() {
	m.windowStart = time.Time{}
	m.windowPeak = 0
}

func (m *cpuMonitor) stop() {
	if m == nil {
		return
	}
	m.invalidate()
	m.slot.close()
	m.slot = nil
	if m.pending != nil {
		p := <-m.pending
		p.slot.close()
	}
}

func (w *PGWorker) demandScope() (cpuScope, bool) {
	status := w.runtimeStatus
	if status == nil || status.State != "applied" || status.AppliedSHA256 == "" ||
		status.AppliedGeneration == 0 || status.AppliedGeneration != status.DesiredGeneration ||
		status.AppliedSHA256 != status.DesiredSHA256 || w.suspensionOperation != "" ||
		w.migrationSources == nil || w.migrationSources.runner == nil ||
		w.qualification == nil || w.resourceOwner == nil || w.resourceOwner.client == nil ||
		w.automatic != nil && w.automatic.pending != nil || w.pendingAutomaticCache() ||
		w.client.Pending() != nil || w.client.PendingAdmissionContinuation() != nil || w.client.PendingLFCAllocation() != nil {
		return cpuScope{}, false
	}
	root := w.resourceOwner.client
	pending, closing := w.client.PendingAdmission()
	if pending != nil || closing != nil || root.Pending() != nil || root.PendingHeldRepair() != nil ||
		root.ArrayAuthorityPending() != nil || root.NormalQuotaPending() != nil {
		return cpuScope{}, false
	}
	instance, epoch := w.Binding()
	return cpuScope{instance, epoch, status.AppliedGeneration, status.AppliedSHA256}, true
}

// Only constants from this package and cpureader are exported to diagnostics.
func (p cpuPoint) failed(stage string, err error) cpuPoint {
	p.sample = nil
	p.readFailure = "cpu_read_" + stage
	switch {
	case errors.Is(err, errCPUSamplingBusy):
		p.readFailure += "_budget"
	case errors.Is(err, context.DeadlineExceeded):
		p.readFailure += "_deadline"
	case errors.Is(err, context.Canceled):
		p.readFailure += "_canceled"
	case errors.Is(err, ErrLeadershipLost):
		p.readFailure += "_leadership"
	}
	return p
}

// Both ends of a counter read must still be from this owner, this PG boot,
// the same journal revision and the same runtime contract. No follow-on write
// is authorized even when all observations agree.
func originalCPUPoint(s *journal.Snapshot, scope cpuScope, actor journal.Owner) (control.Uint64, *vmv1.VirtualMachine, bool) {
	if !s.Dispatchable() {
		return 0, nil, false
	}
	state := s.State()
	vm := s.VirtualMachine()
	b := vm.Spec.DSGABootstrap
	if state.Owner != actor || actor.Epoch != scope.epoch || state.PGInstance == nil ||
		*state.PGInstance != scope.instance || state.ResourceIdentity == nil ||
		state.Sequence == 0 || state.Migration != nil || state.RuntimeBinding != nil ||
		state.Active != nil || state.ServiceClosure != nil ||
		state.InitialHeld == nil && state.BudgetHeld == nil && state.CapacityHeld == nil ||
		b == nil || b.RuntimeContractVersion != vmv1.RuntimeContractFixedCPU || !b.Ready ||
		b.VMUID != scope.instance.VMUID || b.ComputeInstanceID != scope.instance.ComputeInstanceID ||
		vm.Generation <= 0 || vm.Status.Phase != vmv1.VmRunning {
		return 0, nil, false
	}
	return state.Sequence, vm, true
}

func readCPUPoint(ctx context.Context, session *Session, reader *cpureader.Reader, scope cpuScope, verify runtimeselection.CPUCheck) cpuPoint {
	point := cpuPoint{scope: scope, started: time.Now()}
	before, err := session.checkSnapshot(ctx)
	if err != nil {
		return point.failed("owner_before", err)
	}
	seq, firstVM, ok := originalCPUPoint(before, scope, session.Actor())
	if !ok {
		return point.failed("state_before", nil)
	}
	sample, stage, err := reader.ObserveUsageWithStage(ctx, session.binding, scope.instance.ComputeInstanceID)
	if err != nil {
		return point.failed(stage, err)
	}
	// No synchronous network I/O on the admission renewal path. Keep all
	// additional reads within the same optional sampling slot and deadline.
	if verify != nil {
		point.authority, point.approvalUID, err = verify(ctx)
		if err != nil || !point.authority.Active || point.approvalUID == "" {
			if err != nil {
				return point.failed("approval", err)
			}
			point.approvalMissing = true
			return point
		}
	}
	after, err := session.checkSnapshot(ctx)
	if err != nil || ctx.Err() != nil {
		return point.failed("owner_after", errors.Join(err, ctx.Err()))
	}
	last, vm, valid := originalCPUPoint(after, scope, session.Actor())
	if !valid {
		return point.failed("state_after", nil)
	}
	if seq != last || firstVM.Generation != vm.Generation {
		return point.failed("owner_changed", nil)
	}
	point.vm = vm
	point.sample, point.sequence, point.generation = sample, seq, vm.Generation
	return point
}

func (m *cpuMonitor) report(p cpuPoint, signal *cpureader.DemandSignal, reason string) {
	if reason != "" && m.lastReset == reason {
		return
	}
	m.lastReset = reason
	m.observe(CPUDemandObservation{Instance: p.scope.instance, Epoch: p.scope.epoch,
		SelectionSHA256: p.scope.digest, SelectionGeneration: p.scope.generation,
		JournalSequence: p.sequence, At: p.completed, Config: m.config, Signal: signal, ResetReason: reason})
}

func (m *cpuMonitor) accept(p cpuPoint, now time.Time) *cpuProposalEvidence {
	prior := m.previous
	if p.readFailure != "" {
		m.invalidate()
		m.report(p, nil, p.readFailure)
		return nil
	}
	if p.approvalMissing || prior != nil && prior.approvalUID != p.approvalUID {
		m.invalidate()
		m.report(p, nil, "cpu_approval_unavailable_or_changed")
		return nil
	}
	if p.sample == nil || p.started.IsZero() || !p.completed.After(p.started) || p.completed.After(now) ||
		now.Sub(p.started) > m.maxAge || p.completed.Sub(p.started) > time.Duration(m.config.MaximumReadSeconds)*time.Second {
		m.invalidate()
		m.report(p, nil, "unconfirmed_cpu_read")
		return nil
	}
	if prior == nil {
		m.previous = &p
		m.report(p, nil, "awaiting_second_observation")
		return nil
	}
	if prior.scope != p.scope || prior.sequence != p.sequence || prior.generation != p.generation {
		m.invalidate()
		m.report(p, nil, "owner_or_journal_changed")
		return nil
	}
	interval, err := cpureader.UsageBetween(prior.sample, p.sample, now, m.interval, m.gap, m.maxAge)
	if err != nil || interval == nil || interval.Current.Generation != p.generation {
		m.invalidate()
		m.report(p, nil, "invalid_cpu_interval")
		return nil
	}
	if m.reconcileCPU(p, *interval) {
		return nil
	}
	return m.evaluate(p, *interval)
}

// 只在当值 Owner 的串行循环中传递本轮证据。诊断回调可保存或修改收到的
// 指针，因此先冻结信号和原窗口。没有连续证据时不沿用上次的建议。
func (m *cpuMonitor) evaluate(p cpuPoint, interval cpureader.UsageInterval) *cpuProposalEvidence {
	before := m.window
	signal, err := m.window.Evaluate(m.config, interval)
	if err != nil {
		m.invalidate()
		m.report(p, nil, "ambiguous_cpu_demand")
		return nil
	}
	// WindowMillis 只累计区间的最短时长，不能从完成时间倒推出最早读数。
	// 每个区间至少一秒，故新方向的第一个区间可由本轮最短时长唯一识别。
	// 方向变化或冷却打断时，不允许把旧窗口算到新的授权周期内。
	if signal.WindowMillis == 0 {
		m.resetTrend()
	} else if !signal.HoldsLowWindow() && signal.WindowMillis == uint32(interval.ElapsedMin/time.Millisecond) {
		m.resetTrend()
		if m.previous != nil {
			m.windowStart = m.previous.started
		}
	}
	if !m.windowStart.IsZero() {
		m.windowPeak = max(m.windowPeak, signal.WindowCostMillicores())
	}
	m.previous = &p
	var evidence *cpuProposalEvidence
	if signal.Kind == cpureader.DemandHigh || signal.Kind == cpureader.DemandLow {
		evidence = &cpuProposalEvidence{
			scope: p.scope, sequence: p.sequence, started: p.started, completed: p.completed,
			windowStart: m.windowStart, windowPeak: m.windowPeak,
			before: before, interval: interval, signal: signal,
		}
		m.resetTrend()
	}
	m.report(p, &signal, "")
	return evidence
}

// There is at most one cancelable, read-only collection per PG session.
// No queued work, no worker access from the GET goroutine, and no shared
// mutable state survives a session handoff. A slow response is discarded.
func (m *cpuMonitor) tick(ctx context.Context, worker *PGWorker, eligible bool) *cpuProposalEvidence {
	if m == nil {
		return nil
	}
	if !eligible || ctx.Err() != nil {
		m.invalidate()
		return nil
	}
	scope, ok := worker.demandScope()
	if !ok {
		m.invalidate()
		return nil
	}
	if m.scope != scope {
		m.invalidate()
		m.outstanding = nil
		m.scope = scope
		m.lastReset = ""
	}
	now := time.Now()
	if m.pending != nil {
		select {
		case p := <-m.pending:
			now = time.Now()
			if evidence := m.take(ctx, scope, p, now); evidence != nil {
				return evidence
			}
		default:
			return nil
		}
	}
	if now.Before(m.next) || ctx.Err() != nil {
		return nil
	}
	if worker.appliedCPU == nil || m.approvals == nil {
		m.start(ctx, worker.session, worker.migrationSources.runner, scope)
		return nil
	}
	verify := m.approvals(scope.generation, scope.digest)
	if verify == nil {
		m.invalidate()
		return nil
	}
	m.startChecked(ctx, worker.session, worker.migrationSources.runner, scope, verify)
	return nil
}

// Only eligible owner ticks may present the same turn again. A denied turn
// breaks the window. Rechecking its position costs no API request, and the
// ordinary per-instance interval still applies after every attempted read.
func (m *cpuMonitor) start(ctx context.Context, session *Session, reader *cpureader.Reader, scope cpuScope) {
	m.startChecked(ctx, session, reader, scope, nil)
}

func (m *cpuMonitor) startChecked(ctx context.Context, session *Session, reader *cpureader.Reader, scope cpuScope, verify runtimeselection.CPUCheck) {
	if m.turn == nil {
		m.turn = &cpuSamplingTurn{}
	}
	read, release, ok := m.budget.tryAcquire(ctx, m.turn)
	if !ok {
		m.resetBaseline()
		now := time.Now()
		m.next = now.Add(m.poll)
		if ctx.Err() != nil {
			m.invalidate()
		} else {
			m.report(cpuPoint{scope: scope, completed: now}, nil, "cpu_sampling_budget_busy")
		}
		return
	}
	results := make(chan cpuPoint, 1)
	read, cancel := context.WithCancel(read)
	m.pending, m.cancel, m.invalidated = results, cancel, false
	// Only a potential action may retain the original collection slot.
	// stop drains the channel on shutdown, including a cancelled read.
	retain := m.enabled && verify != nil && m.previous != nil && m.outstanding == nil
	go func() {
		if err := m.budget.beginSample(read, verify != nil); err != nil {
			release()
			results <- (cpuPoint{scope: scope, completed: time.Now()}).failed("start", err)
			return
		}
		if !retain {
			results <- collectCPUPoint(cpuSurplusRead(read), release, session, reader, scope, verify)
			return
		}
		// Preserve room for the independent, fail-fast owner checks. The
		// retained slot below always uses the original unmarked context.
		p := readCPUPoint(cpuActionRead(read), session, reader, scope, verify)
		p.completed = time.Now()
		if read.Err() != nil || p.sample == nil {
			if p.sample != nil {
				p = p.failed("completion", read.Err())
			}
			release()
		} else {
			p.slot = &cpuApplySlot{ctx: read, release: func() { cancel(); release() }}
		}
		results <- p
	}()
}

func collectCPUPoint(ctx context.Context, release func(), session *Session, reader *cpureader.Reader, scope cpuScope, verify runtimeselection.CPUCheck) cpuPoint {
	defer release()
	p := readCPUPoint(ctx, session, reader, scope, verify)
	p.completed = time.Now()
	if ctx.Err() != nil && p.sample != nil {
		p = p.failed("completion", ctx.Err())
	}
	return p
}

// take consumes exactly one result, always on the serial owner. Both the
// periodic fallback and the idle select use the same freshness checks, and
// neither accepts a read that crossed an invalidation or a scope change.
func (m *cpuMonitor) take(ctx context.Context, scope cpuScope, p cpuPoint, now time.Time) *cpuProposalEvidence {
	if p.slot != nil {
		m.slot = p.slot
		p.slot = nil
	} else {
		m.cancel()
	}
	m.cancel, m.pending = nil, nil
	m.next = p.completed.Add(m.interval)
	if m.invalidated || p.scope != scope || m.scope != scope || ctx.Err() != nil {
		m.invalidate()
		return nil
	}
	evidence := m.accept(p, now)
	if ctx.Err() != nil {
		m.invalidate()
		return nil
	}
	return evidence
}

// Only the first idle wait after launching a read may consume it early.
// A busy owner never queues a second read, prolongs a pending turn or moves
// a native lease deadline. The fallback remains the normal audited tick.
func (m *cpuMonitor) idleRead(eligible, withinRenewal bool, before <-chan cpuPoint) <-chan cpuPoint {
	if m == nil || !eligible || !withinRenewal || m.invalidated || m.slot != nil ||
		m.pending == nil || before == m.pending {
		return nil
	}
	return m.pending
}
