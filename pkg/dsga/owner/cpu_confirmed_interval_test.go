package owner

import (
	"strings"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
)

// Use the existing action and counter contracts. No sockets, clocks or control writes.
func confirmedInterval(t *testing.T) (*cpuMonitor, cpuPoint, cpureader.UsageInterval) {
	t.Helper()
	_, _, e, m := actionFixture(t)
	a, p, o := actionReceipt(t)
	m.outstanding = &a
	m.observe = func(CPUDemandObservation) {}
	m.resetBaseline()
	p.sample = &cpureader.UsageSample{}
	o.ObservedBootTimeNS = a.before.ObservedBootTimeNS + uint64(e.interval.ElapsedMax+time.Second)
	e.interval.Current = o
	e.interval.UsageUS = 0
	return m, p, e.interval
}

func TestCPUConfirmedIntervalCooldownOnly(t *testing.T) {
	m, p, span := confirmedInterval(t)
	var reports []CPUDemandObservation
	m.observe = func(v CPUDemandObservation) { reports = append(reports, v) }
	if !m.reconcileCPU(p, span) || m.outstanding != nil || m.previous == nil || m.previous.sample != p.sample ||
		len(reports) != 1 || reports[0].ResetReason != "cpu_target_observed" || reports[0].Signal != nil ||
		m.windowPeak != 0 || !m.windowStart.IsZero() {
		t.Fatal("settled turn must only anchor cooldown")
	}
	for i, nonce := range []string{"2", "3"} {
		span.Current.ObservationNonce = strings.Repeat(nonce, 32)
		span.Current.ObservedBootTimeNS += uint64(span.ElapsedMin)
		span.Current.Statistics.Periods += span.Statistics.Periods
		s, err := m.window.Evaluate(m.config, span)
		if err != nil {
			t.Fatal(err)
		}
		if i == 0 && (s.Reason != "cooldown" || s.WindowMillis != 0 || s.CooldownRemainingMillis != 0) {
			t.Fatal("interval crossing cooldown counted toward demand", s)
		}
		if i == 1 && (s.Kind != cpureader.DemandLow || s.WindowMillis != uint32(span.ElapsedMin/time.Millisecond)) {
			t.Fatal("expected only the new low interval", s)
		}
	}
}
func TestCPUConfirmedIntervalDiscardsUnsettled(t *testing.T) {
	for i, change := range []func(*cpuMonitor, *cpuPoint, *cpureader.UsageInterval){
		func(m *cpuMonitor, _ *cpuPoint, _ *cpureader.UsageInterval) { m.outstanding.submitted = false },
		func(_ *cpuMonitor, p *cpuPoint, _ *cpureader.UsageInterval) { p.approvalUID += "new" },
		func(_ *cpuMonitor, p *cpuPoint, _ *cpureader.UsageInterval) { p.generation++ },
		func(_ *cpuMonitor, _ *cpuPoint, s *cpureader.UsageInterval) { s.Current.Pending = true },
		func(_ *cpuMonitor, _ *cpuPoint, s *cpureader.UsageInterval) { s.Current.QuotaUS-- },
		func(m *cpuMonitor, _ *cpuPoint, s *cpureader.UsageInterval) {
			s.Current.ObservedBootTimeNS = m.outstanding.before.ObservedBootTimeNS + uint64(s.ElapsedMax)
		},
		func(_ *cpuMonitor, _ *cpuPoint, s *cpureader.UsageInterval) { s.ElapsedMin = 0 },
		func(_ *cpuMonitor, p *cpuPoint, _ *cpureader.UsageInterval) { p.sample = nil },
		func(m *cpuMonitor, _ *cpuPoint, _ *cpureader.UsageInterval) { m.window = cpureader.DemandWindow{} },
	} {
		m, p, span := confirmedInterval(t)
		change(m, &p, &span)
		baseline := m.window
		if !m.reconcileCPU(p, span) || m.previous != nil || m.window != baseline {
			t.Fatalf("invalid interval spent cooldown or seeded a baseline at %d", i)
		}
	}
}
func TestCPUConfirmedIntervalRequiresNewSample(t *testing.T) {
	m, p, span := confirmedInterval(t)
	m.reconcileCPU(p, span)
	if m.previous == nil {
		t.Fatal("missing stable anchor")
	}
	if _, err := m.window.Evaluate(m.config, span); err == nil {
		t.Fatal("duplicate interval")
	}
	m.invalidate()
	if m.previous != nil || !m.windowStart.IsZero() || m.windowPeak != 0 {
		t.Fatal("retained stale pressure")
	}
}
