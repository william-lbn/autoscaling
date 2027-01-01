package vmguard

import (
	"context"
	"testing"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

func stableInput() steadySample {
	return steadySample{source: steadySource{milliCPU: 1000, owner: journal.Owner{HolderID: "owner", Epoch: 2}, lease: "lease", claimVersion: "14", sequence: 4, journalSequence: 5, generation: 3},
		start: time.Unix(1000, 0), advance: 40 * time.Millisecond, publish: 80 * time.Millisecond, unchanged: true}
}

func TestRunnerSteadyChargesEveryMandatoryRead(t *testing.T) {
	s := stableInput()
	if s.interval() != compactDispatchInterval {
		t.Fatal("must cap CPU debt")
	}
	s.source.milliCPU = 2000
	if s.interval() != compactDispatchInterval {
		t.Fatal("budget omitted mandatory time")
	}
	s.source.milliCPU = 4000
	if s.interval() != 0 {
		t.Fatal("cheap tick was coalesced")
	}
	s.source.milliCPU = 0
	if s.interval() != 0 {
		t.Fatal("missing entitlement")
	}
}

func TestRunnerSteadyOnlyAfterUnchangedSuccess(t *testing.T) {
	for i := 0; i < 4; i++ {
		s := stableInput()
		switch i {
		case 0:
			s.unchanged = false
		case 1:
			s.advance = -1
		case 2:
			s.publish = -1
		case 3:
			s.publish = 0
		}
		var w quietWindow
		w.arm(stableInput())
		w.arm(s)
		next := stableInput()
		next.start = s.start.Add(time.Second)
		if w.skip(next, next.start) {
			t.Fatal(i)
		}
	}
}

func TestRunnerSteadyNeverSlidesDeadline(t *testing.T) {
	s := stableInput()
	var w quietWindow
	w.arm(s)
	for i := 1; i <= 4; i++ {
		now := s.start.Add(time.Duration(i) * time.Second)
		tick := s
		tick.start = now
		if w.skip(tick, now) != (i < 4) {
			t.Fatal(i)
		}
	}
	w.arm(s)
	if w.skip(s, s.start.Add(-time.Nanosecond)) {
		t.Fatal("backward time")
	}
	w.arm(s)
	if w.skip(s, s.start.Add(3*time.Second+time.Millisecond)) {
		t.Fatal("queued tick could overrun horizon")
	}
}

func TestRunnerSteadySourceInvalidation(t *testing.T) {
	for i := 0; i < 8; i++ {
		s := stableInput()
		var w quietWindow
		w.arm(s)
		switch i {
		case 0:
			s.source.milliCPU++
		case 1:
			s.source.sequence++
		case 2:
			s.source.journalSequence++
		case 3:
			s.source.generation++
		case 4:
			s.source.lease += "new"
		case 5:
			s.source.claimVersion += "new"
		case 6:
			s.source.owner.Epoch++
		case 7:
			s.source.owner.HolderID += "new"
		}
		tick := s
		tick.start = tick.start.Add(time.Second)
		stable := stableInput()
		stable.start = tick.start
		if w.skip(tick, tick.start) || w.skip(stable, stable.start) {
			t.Fatal(i)
		}
	}
}

func TestRunnerSteadyOnlyRunningAndIdle(t *testing.T) {
	r := Runner{node: "host", pod: "runner", birth: Birth{ProtocolVersion: 2, InitialMode: &InitialBootstrapMode{}}}
	var vm vmv1.VirtualMachine
	vm.Generation = 1
	vm.Status.Node = r.node
	vm.Status.PodName = r.pod
	vm.Status.Phase = vmv1.VmRunning
	vm.Spec.Guest.CPUs.Use = 1350
	var model journal.Model
	source := func() steadySource { return r.idleSource(&vm, model, "lease", "rv", 1) }
	if source().milliCPU != 1350 {
		t.Fatal("user size")
	}
	model.Active = &journal.Operation{}
	if source().milliCPU != 0 {
		t.Fatal("active")
	}
	model.Active = nil
	model.Migration = &journal.MigrationOperation{}
	if source().milliCPU != 0 {
		t.Fatal("migration")
	}
	model.Migration = nil
	vm.Status.Phase = vmv1.VmScaling
	if source().milliCPU != 0 {
		t.Fatal("scaling")
	}
	vm.Status.Phase = vmv1.VmRunning
	vm.Status.Node += "changed"
	if source().milliCPU != 0 {
		t.Fatal("relocated")
	}
}

type tickCostCounter struct{ cpu time.Duration }

func (m *tickCostCounter) runnerCPU() (time.Duration, bool) {
	m.cpu += time.Millisecond
	return m.cpu, true
}

func TestRunnerSteadyDispatchOverridesDeferral(t *testing.T) {
	f, native, _ := runnerBudgetRESTFixture(t)
	p := steadyPoll{meter: &tickCostCounter{}}
	s := stableInput()
	s.start = time.Now()
	p.window.arm(s)
	if err := f.runner.periodicTick(context.Background(), nil, &p); err != nil {
		t.Fatal(err)
	}
	r := readFixtureRecord(t, f.runner.engine)
	if native.writes != 1 || r.Pending != nil || r.LastPublished == nil || p.window != (quietWindow{}) {
		t.Fatal("command and receipt must run immediately")
	}
}

func TestRunnerSteadyRejectsCancellationAndRestarts(t *testing.T) {
	f := newRunnerFixture(t)
	p := steadyPoll{meter: &tickCostCounter{}}
	p.window.arm(stableInput())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if f.runner.periodicTick(ctx, nil, &p) == nil || p.window != (quietWindow{}) {
		t.Fatal("cancellation must clear pacing state")
	}
}

func TestRunnerCadenceChargesDispatchOnce(t *testing.T) {
	s := stableInput()
	s.source.milliCPU = 2000
	s.advance = 13 * time.Millisecond
	s.publish = 131 * time.Millisecond
	var w quietWindow
	w.arm(s)
	for i := 1; i <= 4; i++ {
		tick := s
		tick.start = s.start.Add(time.Duration(i)*time.Second + time.Millisecond)
		if w.skip(tick, tick.start.Add(tick.advance)) != (i < 4) {
			t.Fatalf("tick %d", i)
		}
	}
}

func TestRunnerCadenceForcesPollAfterBurstOrOverrun(t *testing.T) {
	s := stableInput()
	var w quietWindow
	w.arm(s)
	for i := 1; i <= 4; i++ {
		tick := s
		tick.start = s.start.Add(time.Duration(i) * 100 * time.Millisecond)
		if w.skip(tick, tick.start.Add(time.Millisecond)) != (i < 4) {
			t.Fatal("burst extended the poll count")
		}
	}
	w.arm(s)
	overdue := s
	overdue.start = s.start.Add(compactDispatchInterval - time.Millisecond)
	if w.skip(overdue, overdue.start.Add(2*time.Millisecond)) {
		t.Fatal("crossed deadline during authority")
	}
	w.arm(s)
	if w.skip(s, s.start.Add(time.Second)) {
		t.Fatal("overrun queued a tick")
	}
}

func TestRunnerCadenceCostBoundary(t *testing.T) {
	s := stableInput()
	s.source.milliCPU = 1750
	s.advance = 20 * time.Millisecond
	s.publish = 67500 * time.Microsecond
	if s.interval() != 0 {
		t.Fatal("exact budget must retain normal frequency")
	}
	s.publish++
	if s.interval() != compactDispatchInterval {
		t.Fatal("over budget must use bounded polling")
	}
	s.advance = time.Duration(1<<63 - 1)
	if s.interval() != compactDispatchInterval {
		t.Fatal("counter overflow")
	}
}
