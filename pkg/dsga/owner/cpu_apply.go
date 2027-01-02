package owner

import (
	"context"
	"errors"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// An action may only finish the same sampling turn. The original context
// retains the shared business reserve and absolute read deadline. No retry
// path, new token bucket, detached client or additional watch is created.
type cpuApplySlot struct {
	ctx     context.Context
	release func()
}

func (s *cpuApplySlot) close() {
	if s != nil {
		s.release()
	}
}

// Keep transport details on the operator side. Never log the client error,
// owner identity, approval contents or an API response.
func cpuActionFailure(stage string, err error) string {
	switch {
	case errors.Is(err, errCPUSamplingBusy):
		return stage + "_budget"
	case errors.Is(err, context.DeadlineExceeded):
		return stage + "_deadline"
	case errors.Is(err, context.Canceled):
		return stage + "_canceled"
	case errors.Is(err, ErrLeadershipLost):
		return stage + "_leadership"
	default:
		return stage + "_unavailable"
	}
}

type cpuOutstanding struct {
	scope     cpuScope
	proof     string
	before    runnercpu.Observation
	rv        string
	target    uint32
	submitted bool
}

// Even a confirmed PATCH only acknowledges the declarative target. Require
// fresh challenge responses on the original topology and the actual quota.
// A later resource version with the old generation fences a lost request.
func (a cpuOutstanding) settled(p cpuPoint, o runnercpu.Observation) (string, bool) {
	if p.scope != a.scope || p.approvalUID != a.proof || p.approvalMissing ||
		!p.authority.Active || p.authority.Runner != a.before.Identity || p.authority.LedgerOrigin != a.before.NodeCommitment.LedgerOrigin {
		return "cpu_target_superseded", true
	}
	vm := p.vm
	b := a.before
	if vm == nil || vm.DeletionTimestamp != nil || vm.Status.Phase != vmv1.VmRunning ||
		string(vm.UID) != b.Identity.VMUID || vm.ResourceVersion == "" || vm.ResourceVersion == a.rv ||
		vm.Generation != p.generation || o.Generation != vm.Generation || o.Pending || o.Validate() != nil ||
		o.Identity != b.Identity || o.ObservationNonce == "" || o.ObservationNonce == b.ObservationNonce ||
		o.ObservedBootTimeNS <= b.ObservedBootTimeNS || o.CgroupDevice != b.CgroupDevice || o.CgroupInode != b.CgroupInode ||
		o.QEMUPID != b.QEMUPID || o.QEMUStartTicks != b.QEMUStartTicks ||
		o.NodeCommitment.LedgerOrigin != b.NodeCommitment.LedgerOrigin ||
		o.NodeCommitment.LedgerSequence < b.NodeCommitment.LedgerSequence ||
		o.NodeCommitment.CommittedMillicores != b.NodeCommitment.CommittedMillicores ||
		o.MaximumMillicores != b.MaximumMillicores || o.CommittedMillicores != b.CommittedMillicores {
		return "cpu_target_waiting_for_runner", false
	}
	maxCPU, pod, err := vm.Spec.DSGARuntimeCPUBudget()
	use := uint32(vm.Spec.Guest.CPUs.Use)
	actual, qerr := o.Millicores()
	if err != nil || maxCPU != b.MaximumMillicores || pod != b.CommittedMillicores || qerr != nil ||
		actual != use || o.TargetMillicores != use || o.OnlineVCPUs != vm.Spec.Guest.CPUs.Use.RoundedUp() {
		return "cpu_target_waiting_for_runner", false
	}
	switch {
	case vm.Generation == b.Generation+1 && use == a.target:
		return "cpu_target_observed", true
	case vm.Generation > b.Generation:
		return "cpu_target_superseded", true
	case !a.submitted && vm.Generation == b.Generation && use == b.TargetMillicores:
		return "cpu_target_write_fenced", true
	default:
		return "cpu_target_waiting_for_runner", false
	}
}

func (m *cpuMonitor) reconcileCPU(p cpuPoint, span cpureader.UsageInterval) bool {
	if m.outstanding == nil {
		return false
	}
	attempt := m.outstanding
	reason, done := attempt.settled(p, span.Current)
	if done {
		m.outstanding = nil
	}
	// accept has already checked both fresh points, including their
	// approval UID, journal, Runner, cgroup, generation and actual quota.
	// Drop all pre-write trend and counter state. Only a confirmed pair
	// wholly after the submitted observation can advance that cooldown.
	m.resetBaseline()
	if reason == "cpu_target_observed" && attempt.submitted && p.sample != nil &&
		span.ElapsedMax > 0 && span.Current.ObservedBootTimeNS-attempt.before.ObservedBootTimeNS > uint64(span.ElapsedMax) {
		candidate := m.window
		signal, err := candidate.Evaluate(m.config, span)
		if err == nil && signal.Kind == cpureader.DemandHold && signal.Reason == "cooldown" && signal.WindowMillis == 0 {
			// The second point is the start of the next interval, never
			// evidence of low load. This turn cannot propose a new action.
			m.previous, m.window = &p, candidate
		}
	}
	m.report(p, nil, reason)
	return true
}

// Refuse both stale proposals and observations copied from the diagnostic
// callback. Re-evaluate the original evidence against the new Owner read.
func (m *cpuMonitor) actionTarget(now time.Time, c cpuProposalContext, proof string, e cpuProposalEvidence) (uint32, bool) {
	p := m.previous
	if !m.enabled || m.outstanding != nil || m.invalidated || m.pending != nil ||
		p == nil || p.vm == nil || p.scope != m.scope || p.approvalMissing || p.approvalUID == "" || proof != p.approvalUID ||
		p.started != e.started || p.completed != e.completed || p.sequence != e.sequence ||
		c.vm == nil || c.scope != m.scope || c.sequence != p.sequence || p.generation != p.vm.Generation ||
		c.vm.UID != p.vm.UID || c.vm.Generation != p.generation || c.vm.ResourceVersion != p.vm.ResourceVersion ||
		c.vm.Status.PodName != p.vm.Status.PodName || c.vm.Status.PodIP != p.vm.Status.PodIP || c.vm.Status.Node != p.vm.Status.Node {
		return 0, false
	}
	original := c
	original.vm, original.authority = p.vm, p.authority
	wanted, ok := proposeCPU(now, original, e)
	if !ok {
		return 0, false
	}
	target, ok := proposeCPU(now, c, e)
	if !ok || wanted != target {
		return 0, false
	}
	return target, true
}

func (m *cpuMonitor) finishSample(w *PGWorker, e *cpuProposalEvidence, renew time.Time) {
	if m == nil || m.slot == nil {
		return
	}
	slot := m.slot
	m.slot = nil
	defer slot.close()
	if !m.enabled || e == nil || m.outstanding != nil || m.approvals == nil || w == nil ||
		w.appliedCPU == nil || w.appliedCPU.CPU == nil || w.session == nil || m.previous == nil {
		return
	}
	p := *m.previous
	defer m.invalidate()
	scope, ok := w.demandScope()
	if !ok || scope != m.scope {
		return
	}
	c := cpuProposalContext{selection: *w.appliedCPU, applied: *w.runtimeStatus, vm: p.vm, authority: p.authority, scope: scope,
		sequence: p.sequence, config: m.config, poll: m.poll, window: m.window}
	now := time.Now()
	target, ok := m.actionTarget(now, c, p.approvalUID, *e)
	if !ok {
		return
	}
	end := now.Add(m.poll)
	for _, limit := range []time.Time{renew, e.started.Add(m.maxAge), time.Unix(int64(c.selection.CPU.ExpiresAtUnix), 0)} {
		if !limit.IsZero() && limit.Before(end) {
			end = limit
		}
	}
	ctx, cancel := context.WithDeadline(slot.ctx, end)
	defer cancel()
	s := w.session
	stop := context.AfterFunc(s.ctx, cancel)
	defer stop()
	if ctx.Err() != nil || s.ctx.Err() != nil {
		m.report(p, nil, "cpu_target_window_expired")
		return
	}
	snapshot, err := s.checkSnapshot(ctx)
	if err != nil {
		m.report(p, nil, cpuActionFailure("cpu_target_owner", err))
		return
	}
	seq, vm, ok := originalCPUPoint(snapshot, scope, s.Actor())
	verify := m.approvals(scope.generation, scope.digest)
	if !ok || verify == nil || seq != p.sequence {
		m.report(p, nil, "cpu_target_owner_changed")
		return
	}
	fresh, uid, err := verify(ctx)
	if err != nil {
		m.report(p, nil, cpuActionFailure("cpu_target_approval", err))
		return
	}
	c.vm, c.authority = vm, fresh
	again, approved := m.actionTarget(time.Now(), c, uid, *e)
	if !approved || again != target || ctx.Err() != nil || s.ctx.Err() != nil {
		m.report(p, nil, "cpu_target_not_current")
		return
	}
	_, err = s.store.RequestCPU(ctx, snapshot, s.Actor(), scope.instance, seq, e.interval.Current, target)
	var uncertain *journal.UnconfirmedWrite
	if err != nil && !errors.As(err, &uncertain) {
		m.report(p, nil, "cpu_target_precondition_failed")
		return
	}
	m.outstanding = &cpuOutstanding{scope: scope, proof: uid, before: e.interval.Current, rv: vm.ResourceVersion, target: target, submitted: err == nil}
	if err != nil {
		m.report(p, nil, "cpu_target_pending_readback")
		return
	}
	m.report(p, nil, "cpu_target_submitted")
}
