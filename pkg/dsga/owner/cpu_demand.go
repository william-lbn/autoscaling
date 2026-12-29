package owner

import (
	"context"
	"fmt"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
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
	scope              cpuScope
	sequence           control.Uint64
	generation         int64
	sample             *cpureader.UsageSample
	started, completed time.Time
}

type cpuMonitor struct {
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
	lastReset             string
}

func newCPUMonitor(o PGLoopOptions) (*cpuMonitor, error) {
	c := o.CPUDemand
	if c == nil && o.ObserveCPUDemand == nil && o.CPUSamplingBudget == nil {
		return nil, nil
	}
	if c == nil || o.ObserveCPUDemand == nil || o.RuntimeSelection == nil || c.Validate() != nil ||
		o.CPUSamplingBudget == nil || o.CPUSamplingBudget.work == nil || o.CPUSamplingBudget.demand != *c ||
		o.PollInterval <= 0 || o.PollInterval > time.Duration(c.SampleIntervalSeconds)*time.Second ||
		time.Duration(c.MaximumSampleGapSeconds-c.SampleIntervalSeconds-2*c.MaximumReadSeconds)*time.Second < o.PollInterval {
		return nil, fmt.Errorf("CPU observation requires an explicit runtime selection, sampling cadence and shared budget")
	}
	return &cpuMonitor{config: *c, observe: o.ObserveCPUDemand, budget: o.CPUSamplingBudget, poll: o.PollInterval,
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
	m.previous = nil
	m.window.ResetBaseline()
}

func (m *cpuMonitor) stop() {
	if m == nil {
		return
	}
	m.invalidate()
	if m.pending != nil {
		<-m.pending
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

// Both ends of a counter read must still be from this owner, this PG boot,
// the same journal revision and the same runtime contract. No follow-on write
// is authorized even when all observations agree.
func originalCPUPoint(s *journal.Snapshot, scope cpuScope, actor journal.Owner) (control.Uint64, int64, bool) {
	if !s.Dispatchable() {
		return 0, 0, false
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
		return 0, 0, false
	}
	return state.Sequence, vm.Generation, true
}

func readCPUPoint(ctx context.Context, session *Session, reader *cpureader.Reader, scope cpuScope) cpuPoint {
	point := cpuPoint{scope: scope, started: time.Now()}
	before, err := session.checkSnapshot(ctx)
	if err != nil {
		return point
	}
	seq, gen, ok := originalCPUPoint(before, scope, session.Actor())
	if !ok {
		return point
	}
	sample, err := reader.ObserveUsage(ctx, session.binding, scope.instance.ComputeInstanceID)
	if err != nil {
		return point
	}
	after, err := session.checkSnapshot(ctx)
	if err != nil || ctx.Err() != nil {
		return point
	}
	if last, g, valid := originalCPUPoint(after, scope, session.Actor()); !valid || seq != last || gen != g {
		return point
	}
	point.sample, point.sequence, point.generation = sample, seq, gen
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

func (m *cpuMonitor) accept(p cpuPoint, now time.Time) {
	prior := m.previous
	if p.sample == nil || p.started.IsZero() || !p.completed.After(p.started) || p.completed.After(now) ||
		now.Sub(p.started) > m.maxAge || p.completed.Sub(p.started) > time.Duration(m.config.MaximumReadSeconds)*time.Second {
		m.invalidate()
		m.report(p, nil, "unconfirmed_cpu_read")
		return
	}
	if prior == nil {
		m.previous = &p
		m.report(p, nil, "awaiting_second_observation")
		return
	}
	if prior.scope != p.scope || prior.sequence != p.sequence || prior.generation != p.generation {
		m.invalidate()
		m.report(p, nil, "owner_or_journal_changed")
		return
	}
	interval, err := cpureader.UsageBetween(prior.sample, p.sample, now, m.interval, m.gap, m.maxAge)
	if err != nil || interval == nil || interval.Current.Generation != p.generation {
		m.invalidate()
		m.report(p, nil, "invalid_cpu_interval")
		return
	}
	signal, err := m.window.Evaluate(m.config, *interval)
	if err != nil {
		m.invalidate()
		m.report(p, nil, "ambiguous_cpu_demand")
		return
	}
	m.previous = &p
	m.report(p, &signal, "")
}

// There is at most one cancelable, read-only collection per PG session.
// No queued work, no worker access from the GET goroutine, and no shared
// mutable state survives a session handoff. A slow response is discarded.
func (m *cpuMonitor) tick(ctx context.Context, worker *PGWorker, eligible bool) {
	if m == nil {
		return
	}
	if !eligible || ctx.Err() != nil {
		m.invalidate()
		return
	}
	scope, ok := worker.demandScope()
	if !ok {
		m.invalidate()
		return
	}
	if m.scope != scope {
		m.invalidate()
		m.scope = scope
		m.lastReset = ""
	}
	now := time.Now()
	if m.pending != nil {
		select {
		case p := <-m.pending:
			now = time.Now()
			m.cancel()
			m.cancel = nil
			m.pending = nil
			m.next = p.completed.Add(m.interval)
			if !m.invalidated && p.scope == scope && ctx.Err() == nil {
				m.accept(p, now)
			}
		default:
			return
		}
	}
	if now.Before(m.next) || ctx.Err() != nil {
		return
	}
	m.start(ctx, worker.session, worker.migrationSources.runner, scope)
}

// Only eligible owner ticks may present the same turn again. A denied turn
// breaks the window. Rechecking its position costs no API request, and the
// ordinary per-instance interval still applies after every attempted read.
func (m *cpuMonitor) start(ctx context.Context, session *Session, reader *cpureader.Reader, scope cpuScope) {
	if m.turn == nil {
		m.turn = &cpuSamplingTurn{}
	}
	read, release, ok := m.budget.tryAcquire(ctx, m.turn)
	if !ok {
		m.previous = nil
		m.window.ResetBaseline()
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
	go func() {
		// 发布结果前归还占位，确保 stop 在取消后等到本次归还。
		results <- collectCPUPoint(read, release, session, reader, scope)
	}()
}

func collectCPUPoint(ctx context.Context, release func(), session *Session, reader *cpureader.Reader, scope cpuScope) cpuPoint {
	defer release()
	p := readCPUPoint(ctx, session, reader, scope)
	p.completed = time.Now()
	if ctx.Err() != nil {
		p.sample = nil
	}
	return p
}
