package owner

import (
	"strings"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
)

// A 90m raw peak has room for 125m. A charged 100m peak would hit the next growth threshold exactly.
func TestCPUProposalAdjacentStepChargesEarlierWait(t *testing.T) {
	for _, peak := range []uint64{99, 100} {
		_, c, input := proposalInput(t, 625, 90*3000)
		input.interval.Statistics.PressureSomeTotalUS = (peak - 90) * 3000
		input.interval.Current.Statistics.PressureSomeTotalUS = input.interval.Statistics.PressureSomeTotalUS
		c.config.ShrinkWindowSeconds = 6
		c.selection.CPU.MinimumMillicores, c.authority.Intent.MinimumMillicores = 125, 125
		c.selection.CPU.QualifiedMillicores[0], c.authority.Intent.QualifiedMillicores[0] = 125, 125
		applyProposalSelection(t, &c, &input)
		m := cpuMonitor{config: c.config, poll: c.poll, scope: c.scope,
			previous: &cpuPoint{started: input.windowStart}, observe: func(CPUDemandObservation) {}}
		p := cpuPoint{scope: c.scope, sequence: c.sequence, generation: c.vm.Generation,
			started: input.started, completed: input.completed}
		if m.evaluate(p, input.interval) != nil || m.windowPeak != peak {
			t.Fatal("missing first low interval")
		}
		p.started, p.completed = p.started.Add(3*time.Second), p.completed.Add(3*time.Second)
		last := input.interval
		last.Current.ObservationNonce = strings.Repeat("2", 32)
		last.Current.ObservedBootTimeNS += uint64(3 * time.Second)
		last.Current.Statistics.Periods += last.Statistics.Periods
		last.UsageUS = 0
		last.Statistics.PressureSomeTotalUS = 0
		e := m.evaluate(p, last)
		if e == nil || e.signal.Kind != cpureader.DemandLow || e.windowPeak != peak ||
			e.signal.UpperMillicores != 0 || m.windowPeak != 0 {
			t.Fatal("lost window peak or retained a consumed interval")
		}
		c.window = m.window
		target, ok := proposeCPU(p.completed, c, *e)
		if peak < 100 && (!ok || target != 125) || peak >= 100 && (ok || target != 0) {
			t.Fatalf("peak %dm: target %d, offered %v", peak, target, ok)
		}
	}
}

func TestCPUProposalRejectsRawPeakBelowChargedSample(t *testing.T) {
	now, c, e := proposalInput(t, 625, 90*3000)
	e.interval.Statistics.PressureSomeTotalUS = 30000
	e.interval.Current.Statistics.PressureSomeTotalUS = 30000
	evaluateProposalSignal(t, &c, &e)
	if e.signal.Kind != cpureader.DemandLow || e.signal.WindowCostMillicores() != 100 || e.windowPeak != 90 {
		t.Fatal("unexpected evidence")
	}
	if _, ok := proposeCPU(now, c, e); ok {
		t.Fatal("discarded wait in proposal")
	}
	e.windowPeak = e.signal.WindowCostMillicores()
	if target, ok := proposeCPU(now, c, e); !ok || target != 375 {
		t.Fatal("safe adjacent quota rejected")
	}
}
