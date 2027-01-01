package owner

import (
	"context"
	"testing"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
)

// Protocol records only. No Kubernetes client, mock response or transport.
func actionFixture(t *testing.T) (time.Time, cpuProposalContext, cpuProposalEvidence, *cpuMonitor) {
	t.Helper()
	now, c, e, m := reviewFixture(t)
	m.enabled = true
	m.previous.approvalUID = "approved"
	m.previous.authority = c.authority
	m.previous.vm = c.vm.DeepCopy()
	return now, c, e, m
}

func TestCPUActionChecksIndependentPermission(t *testing.T) {
	now, c, e, m := actionFixture(t)
	if x, ok := m.actionTarget(now, c, "approved", e); !ok || x != 1000 {
		t.Fatal("missing adjacent authorized target")
	}
	for i, f := range []func(*cpuMonitor){
		func(m *cpuMonitor) { m.enabled = false }, func(m *cpuMonitor) { m.invalidated = true },
		func(m *cpuMonitor) { m.previous.authority.Active = false }, func(m *cpuMonitor) { m.outstanding = &cpuOutstanding{} },
		func(m *cpuMonitor) { m.previous.approvalMissing = true }, func(m *cpuMonitor) { m.previous.approvalUID = "other" },
		func(m *cpuMonitor) { m.previous.vm.ResourceVersion += "x" }, func(m *cpuMonitor) { m.previous.vm.Generation++ },
		func(m *cpuMonitor) { m.previous.vm.Status.PodName += "x" }, func(m *cpuMonitor) { m.previous.sequence++ },
		func(m *cpuMonitor) { m.previous.completed = m.previous.completed.Add(time.Nanosecond) },
	} {
		now, c, e, m := actionFixture(t)
		f(m)
		if x, ok := m.actionTarget(now, c, "approved", e); ok || x != 0 {
			t.Fatal("accepted stale or unauthorized action", i)
		}
	}
}

func TestCPUActionRevocationAndChange(t *testing.T) {
	for i, edit := range []func(*cpuProposalContext){
		func(c *cpuProposalContext) { c.authority.Active = false },
		func(c *cpuProposalContext) { c.authority.Runner.RunnerBootID = "another" },
		func(c *cpuProposalContext) { c.authority.Intent.EndpointVersion++ },
		func(c *cpuProposalContext) { c.vm.ResourceVersion += "x" },
		func(c *cpuProposalContext) { c.applied.State = "pending" },
	} {
		now, c, e, m := actionFixture(t)
		edit(&c)
		if _, ok := m.actionTarget(now, c, "approved", e); ok {
			t.Fatal("accepted stale final authority", i)
		}
	}
}

func actionReceipt(t *testing.T) (cpuOutstanding, cpuPoint, runnercpu.Observation) {
	t.Helper()
	_, c, e, m := actionFixture(t)
	p := *m.previous
	a := cpuOutstanding{scope: p.scope, proof: p.approvalUID, before: e.interval.Current, rv: p.vm.ResourceVersion, target: 1000, submitted: true}
	o := a.before
	o.Generation++
	o.ObservationNonce = o.Identity.Incarnation
	o.ObservedBootTimeNS++
	o.QuotaUS = o.PeriodUS
	o.TargetMillicores = a.target
	p.vm = c.vm.DeepCopy()
	p.vm.ResourceVersion += "b"
	p.vm.Generation = o.Generation
	p.generation = o.Generation
	p.vm.Spec.Guest.CPUs.Use = vmv1.MilliCPU(a.target)
	return a, p, o
}

func TestCPUActionRequiresFreshRunnerQuota(t *testing.T) {
	a, p, o := actionReceipt(t)
	if reason, done := a.settled(p, o); reason != "cpu_target_observed" || !done {
		t.Fatal(reason)
	}
	for i, edit := range []func(*runnercpu.Observation){
		func(r *runnercpu.Observation) { r.Pending = true }, func(r *runnercpu.Observation) { r.QuotaUS-- },
		func(r *runnercpu.Observation) { r.ObservationNonce = a.before.ObservationNonce },
		func(r *runnercpu.Observation) { r.ObservedBootTimeNS-- }, func(r *runnercpu.Observation) { r.Generation-- },
		func(r *runnercpu.Observation) { r.CgroupInode++ }, func(r *runnercpu.Observation) { r.Identity.RunnerPodUID += "x" },
		func(r *runnercpu.Observation) { r.QEMUStartTicks++ }, func(r *runnercpu.Observation) { r.NodeCommitment.CommittedMillicores++ },
	} {
		bad := o
		edit(&bad)
		if reason, done := a.settled(p, bad); done || reason == "cpu_target_observed" {
			t.Fatal("counted an unconfirmed transition", i)
		}
	}
	p.vm.Generation++
	o.Generation = p.vm.Generation
	p.generation = o.Generation
	if reason, done := a.settled(p, o); !done || reason != "cpu_target_superseded" {
		t.Fatal("wrong attribution to later generation", reason)
	}
}

func TestCPUActionUnknownDoesNotReplay(t *testing.T) {
	a, p, o := actionReceipt(t)
	a.submitted = false
	if why, done := a.settled(p, o); !done || why != "cpu_target_observed" {
		t.Fatal(why)
	}
	p.vm.ResourceVersion = a.rv
	p.vm.Generation = a.before.Generation
	p.generation = p.vm.Generation
	p.vm.Spec.Guest.CPUs.Use = vmv1.MilliCPU(a.before.TargetMillicores)
	prior := a.before
	prior.ObservationNonce = o.ObservationNonce
	prior.ObservedBootTimeNS = o.ObservedBootTimeNS
	if _, done := a.settled(p, prior); done {
		t.Fatal("same CAS resource version is still ambiguous")
	}
	p.vm.ResourceVersion += "fresh"
	if why, done := a.settled(p, prior); !done || why != "cpu_target_write_fenced" {
		t.Fatal(why)
	}
	a.submitted = true
	if _, done := a.settled(p, prior); done {
		t.Fatal("known commit mistaken for rejected request")
	}
}

func TestCPUActionRetainsOnlyOriginalTurn(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	releases := 0
	slot := &cpuApplySlot{ctx: ctx, release: func() { releases++; cancel() }}
	m := &cpuMonitor{slot: slot}
	m.finishSample(nil, nil, time.Time{})
	m.stop()
	if releases != 1 || ctx.Err() == nil || m.slot != nil {
		t.Fatal("leaked sampling permit")
	}
	ch := make(chan cpuPoint, 1)
	ch <- cpuPoint{slot: &cpuApplySlot{release: func() { releases++ }}}
	m = &cpuMonitor{pending: ch}
	m.stop()
	if releases != 2 {
		t.Fatal("shutdown leaked the draining slot")
	}
	if _, err := newCPUMonitor(PGLoopOptions{ApplyCPU: true}); err == nil {
		t.Fatal("action policy without verification")
	}
}
