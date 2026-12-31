package owner

import (
	"testing"
	"time"
)

func reviewFixture(t *testing.T) (time.Time, cpuProposalContext, cpuProposalEvidence, *cpuMonitor) {
	t.Helper()
	now, c, e := proposalInput(t, 625, 1500000)
	p := cpuPoint{vm: c.vm, sequence: c.sequence, generation: c.vm.Generation, scope: c.scope, started: e.started, completed: e.completed}
	return now, c, e, &cpuMonitor{scope: c.scope, config: c.config, poll: c.poll, window: c.window, previous: &p}
}

func TestCPUReviewIsNotAuthority(t *testing.T) {
	now, c, e, m := reviewFixture(t)
	c.authority.Active = false
	v := m.reviewEvidence(now, c.selection, c.applied, e)
	if v == nil || v.CandidateMillicores != 1000 || v.CurrentMillicores != 625 ||
		v.SelectionSHA256 != c.selection.Digest() || v.ObservationSHA256 != e.signal.ObservationSHA256 ||
		v.JournalSequence != c.sequence || !v.ObservedAt.Equal(e.completed) {
		t.Fatal("lost the observed CPU input or adjacent candidate")
	}
	v.CandidateMillicores = 375
	if target, ok := proposeCPU(now, c, e); ok || target != 0 {
		t.Fatal("diagnostics granted a write without active user approval")
	}
	c.authority.Active = true
	if target, ok := proposeCPU(now, c, e); !ok || target != 1000 {
		t.Fatal("observation mutation changed owner decision")
	}
}

func TestCPUReviewRejectsChangedIdentityAndLateSignal(t *testing.T) {
	for _, edit := range []func(*cpuMonitor){
		func(m *cpuMonitor) { m.previous = nil },
		func(m *cpuMonitor) { m.previous.vm = nil },
		func(m *cpuMonitor) { m.previous.scope.epoch++ },
		func(m *cpuMonitor) { m.previous.generation++ },
		func(m *cpuMonitor) { m.previous.vm.Spec.DSGABootstrap.VMUID = "replacement" },
		func(m *cpuMonitor) { m.previous.vm.Spec.DSGABootstrap.Ready = false },
		func(m *cpuMonitor) { m.previous.sequence++ },
		func(m *cpuMonitor) { m.previous.started = m.previous.started.Add(time.Nanosecond) },
		func(m *cpuMonitor) { m.previous.completed = m.previous.completed.Add(time.Nanosecond) },
		func(m *cpuMonitor) { m.invalidated = true },
	} {
		now, c, e, m := reviewFixture(t)
		edit(m)
		if m.reviewEvidence(now, c.selection, c.applied, e) != nil {
			t.Fatal("review survived a different or invalidated reading")
		}
	}
	now, c, e, m := reviewFixture(t)
	if m.reviewEvidence(now.Add(m.poll+time.Duration(m.config.MaximumReadSeconds)*time.Second), c.selection, c.applied, e) != nil {
		t.Fatal("stale point survived its sampling deadline")
	}
	c.selection.CPU.QualifiedMillicores[1]++
	if m.reviewEvidence(now, c.selection, c.applied, e) != nil {
		t.Fatal("selection mutated after apply")
	}
}
