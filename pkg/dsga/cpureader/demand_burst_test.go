package cpureader

import (
	"math"
	"testing"
	"time"
)

func burstSample(t *testing.T, use uint64, throttled bool) DemandSignal {
	t.Helper()
	const span = uint64(2 * time.Second)
	s, err := demandBounds(use, span, span, 1000)
	if err != nil {
		t.Fatal(err)
	}
	s.Periods = 20
	if throttled {
		s.PeriodUS = 100000
		s.ThrottledPeriods = 1
		s.ThrottledUS = 10000
		s.PressureSomeTotalUS = 20000
	}
	return s
}

func TestCPUBurstDoesNotEarnLowTime(t *testing.T) {
	var trend demandTrend
	c := demandThresholds()
	for i, expected := range []uint32{2000, 2000, 4000, 6000} {
		s := burstSample(t, 100000, i == 1)
		trend.record(c, &s)
		if s.WindowMillis != expected || s.HoldsLowWindow() != (i == 1) || (s.Kind == DemandLow) != (i == 3) {
			t.Fatalf("observation %d: %+v", i, s)
		}
		if i == 1 && (s.Kind != DemandHold || s.WindowCostMillicores() != 115 || s.UsageUS != 100000 || s.ThrottledUS != 10000) {
			t.Fatal("lost the original cost or counters")
		}
	}
}

func TestCPUBurstExactCharge(t *testing.T) {
	c := demandThresholds()
	for _, extra := range []uint64{0, 1} {
		var trend demandTrend
		first := burstSample(t, 100000, false)
		trend.record(c, &first)
		s := burstSample(t, 270000+extra, true)
		trend.record(c, &s)
		if s.HoldsLowWindow() != (extra == 0) || s.Kind != DemandHold || extra == 0 && s.WindowCostMillicores() != 200 {
			t.Fatal(s)
		}
	}
	// Two vCPUs charge both periods and all reported wait per online CPU.
	s := burstSample(t, 100000, true)
	s.QuotaMillicores = 2000
	s.ThrottledPeriods = 2
	cost, ratio, ok := s.interruptedCost()
	if !ok || cost != 280 || ratio != 140 {
		t.Fatal(cost, ratio, ok)
	}
}

func TestCPUBurstCannotStartOrFinish(t *testing.T) {
	c := demandThresholds()
	var trend demandTrend
	for i, v := range []bool{true, false, false, true, false} {
		s := burstSample(t, 100000, v)
		trend.record(c, &s)
		if s.WindowMillis != []uint32{0, 2000, 4000, 4000, 6000}[i] || (s.Kind == DemandLow) != (i == 4) {
			t.Fatal(i, s)
		}
	}
}

func TestCPUBurstRepeatedResets(t *testing.T) {
	c := demandThresholds()
	for _, pattern := range [][]bool{{false, true, true}, {false, true, false, true}} {
		var trend demandTrend
		for _, burst := range pattern {
			s := burstSample(t, 100000, burst)
			trend.record(c, &s)
		}
		if trend != (demandTrend{}) {
			t.Fatal("repeated interruption retained prior credit", trend)
		}
	}
}

func TestCPUBurstAmbiguousClears(t *testing.T) {
	c := demandThresholds()
	for i, damage := range []func(*DemandSignal){
		func(s *DemandSignal) { s.PeriodUS = 0 }, func(s *DemandSignal) { s.PeriodUS = math.MaxUint64 },
		func(s *DemandSignal) { s.ThrottledPeriods = 0 }, func(s *DemandSignal) { s.ThrottledUS = 0 },
		func(s *DemandSignal) { s.ThrottledPeriods = s.Periods }, func(s *DemandSignal) { s.Periods = 0 },
		func(s *DemandSignal) { s.PressureSomeTotalUS = 0 }, func(s *DemandSignal) { s.UsageUS = 0 },
		func(s *DemandSignal) { s.PressureSomeTotalUS = math.MaxUint64 }, func(s *DemandSignal) { s.ThrottledUS = math.MaxUint64 },
		func(s *DemandSignal) { s.UsageUS = math.MaxUint64 }, func(s *DemandSignal) { s.QuotaMillicores = 0 },
	} {
		var trend demandTrend
		first := burstSample(t, 100000, false)
		trend.record(c, &first)
		s := burstSample(t, 100000, true)
		damage(&s)
		trend.record(c, &s)
		if s.Kind != DemandHold || s.WindowMillis != 0 || trend != (demandTrend{}) {
			t.Fatal(i, s)
		}
	}
}

func TestCPUBurstHighAndReset(t *testing.T) {
	c := demandThresholds()
	var window DemandWindow
	for _, b := range []bool{false, true} {
		s := burstSample(t, 100000, b)
		window.trend.record(c, &s)
	}
	if !window.trend.interrupted {
		t.Fatal("no bounded interruption")
	}
	copyOfWindow := window
	window.ResetBaseline()
	if window.trend != (demandTrend{}) {
		t.Fatal("reset retained low demand")
	}
	for i := 0; i < 2; i++ {
		s := burstSample(t, 1700000, true)
		copyOfWindow.trend.record(c, &s)
		if s.HoldsLowWindow() || (s.Kind == DemandHigh) != (i == 1) {
			t.Fatal("growth changed", s)
		}
	}
}
