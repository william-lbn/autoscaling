package cpureader

import (
	"math"
	"testing"
	"time"
)

func measuredBurst(t *testing.T, used uint64) DemandSignal {
	t.Helper()
	const span = uint64(3500 * time.Millisecond)
	s, err := demandBounds(used, span, span, 1000)
	if err != nil {
		t.Fatal(err)
	}
	s.PeriodUS, s.Periods, s.ThrottledPeriods = 100000, 35, 2
	s.ThrottledUS, s.PressureSomeTotalUS = 40000, 60000
	return s
}

func TestCPUAccountedTrend(t *testing.T) {
	c := demandThresholds()
	var trend demandTrend
	for i := 1; i <= 2; i++ {
		s := measuredBurst(t, 400000)
		trend.record(c, &s)
		if s.StartsWindow() != (i == 1) || s.HoldsLowWindow() || s.WindowMillis != uint32(3000*i) ||
			(s.Kind == DemandLow) != (i == 2) || s.WindowCostMillicores() != 200 || s.UsageUS != 400000 || s.UpperMillicores != 115 {
			t.Fatal(i, s, trend)
		}
	}
	if trend.cooldown != 3*time.Second {
		t.Fatal(trend)
	}
	s := measuredBurst(t, 400000)
	trend.record(c, &s)
	if s.Reason != "cooldown" || s.WindowMillis != 0 || s.StartsWindow() {
		t.Fatal(s)
	}
}

func TestCPUAccountedExactResidual(t *testing.T) {
	for _, extra := range []uint64{0, 1} {
		s := measuredBurst(t, 500000+extra)
		var trend demandTrend
		trend.record(demandThresholds(), &s)
		if s.StartsWindow() != (extra == 0) || (s.WindowMillis != 0) != (extra == 0) {
			t.Fatal(s)
		}
		if extra == 0 && s.WindowCostMillicores() != 229 {
			t.Fatal("burst cost missing", s)
		}
	}
}

func TestCPUAccountedIncomplete(t *testing.T) {
	for i, change := range []func(*DemandSignal){
		func(s *DemandSignal) { s.Periods = 37 },
		func(s *DemandSignal) { s.Periods = s.ThrottledPeriods },
		func(s *DemandSignal) { s.PeriodUS = math.MaxUint64 },
		func(s *DemandSignal) { s.PeriodUS = 0 },
		func(s *DemandSignal) { s.UsageUS = math.MaxUint64 },
		func(s *DemandSignal) { s.ThrottledUS = 0 },
		func(s *DemandSignal) { s.PressureSomeTotalUS = 0 },
		func(s *DemandSignal) { s.ElapsedMaxNS = math.MaxUint64 },
		func(s *DemandSignal) { s.ThrottledPeriods = 34 },
		func(s *DemandSignal) { s.ElapsedMaxNS = s.ElapsedMinNS - 1 },
	} {
		s := measuredBurst(t, 400000)
		change(&s)
		var trend demandTrend
		trend.record(demandThresholds(), &s)
		if s.StartsWindow() || s.WindowMillis != 0 || trend != (demandTrend{}) {
			t.Fatal(i, s)
		}
	}
}

func TestCPUAccountedReadBudget(t *testing.T) {
	for _, extra := range []uint64{0, 1} {
		var trend demandTrend
		for i := 0; i < 2; i++ {
			s := measuredBurst(t, 400000)
			s.ElapsedMaxNS += uint64(500*time.Millisecond) + uint64(i)*extra
			trend.record(demandThresholds(), &s)
			if i == 1 && (s.Kind == DemandLow) != (extra == 0) {
				t.Fatal(extra, s, trend)
			}
		}
	}
}

func TestCPUAccountedDirection(t *testing.T) {
	c := demandThresholds()
	var trend demandTrend
	for i, use := range []uint64{400000, 3000000, 400000} {
		s := measuredBurst(t, use)
		trend.record(c, &s)
		if !s.StartsWindow() || s.Kind != DemandHold || (trend.direction == DemandHigh) != (i == 1) ||
			(i == 1 && trend.held != 0) || (i != 1 && trend.held != 500*time.Millisecond) {
			t.Fatal(s, trend)
		}
	}
}

func TestCPUAccountedMultipleCPUs(t *testing.T) {
	s := measuredBurst(t, 1000000)
	s.QuotaMillicores = 2000
	s.UpperPermille = 143
	credit, peak, ratio, ok := s.boundedLow()
	if !ok || credit != 3*time.Second || peak != 458 || ratio != 200 {
		t.Fatal(credit, peak, ratio, ok)
	}
}
