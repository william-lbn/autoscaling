package cpureader

import (
	"math"
	"testing"
	"time"
)

func TestCPUWaitChargeExactBoundary(t *testing.T) {
	// On a fractional quota a runnable thread can still use a whole CPU.
	// The charge must be applied before rounding and before projecting a smaller step.
	const span = uint64(2 * time.Second)
	for _, tc := range []struct {
		quota                uint32
		usage, wait, charged uint64
	}{
		{500, 180000, 20000, 100}, {1250, 460000, 20000, 250}, {2000, 760000, 20000, 400},
	} {
		for _, extra := range []uint64{0, 1} {
			var trend demandTrend
			for i := 0; i < 3; i++ {
				s, err := demandBounds(tc.usage, span, span, tc.quota)
				if err != nil {
					t.Fatal(err)
				}
				s.Periods = 20
				s.PressureSomeTotalUS = tc.wait + extra
				raw := s
				trend.record(demandThresholds(), &s)
				if s.UsageUS != raw.UsageUS || s.UpperPermille != raw.UpperPermille || s.UpperMillicores != raw.UpperMillicores || s.PressureSomeTotalUS != raw.PressureSomeTotalUS {
					t.Fatal("rewrote accounting")
				}
				if extra == 0 {
					if s.WindowCostMillicores() != tc.charged || (s.Kind == DemandLow) != (i == 2) {
						t.Fatalf("wrong projected cost %+v", s)
					}
				} else if s.Reason != "pressure" || s.WindowMillis != 0 || s.Kind != DemandHold {
					t.Fatalf("lost one microsecond %+v", s)
				}
			}
		}
	}
}

func TestCPUWaitCannotSubstituteForUsage(t *testing.T) {
	const span = uint64(2 * time.Second)
	for _, damage := range []func(*DemandSignal){
		func(s *DemandSignal) { s.Periods = 0 }, func(s *DemandSignal) { s.UsageUS = 0 },
		func(s *DemandSignal) { s.ThrottledUS = 1 }, func(s *DemandSignal) { s.ThrottledPeriods = 1 },
		func(s *DemandSignal) { s.PressureSomeTotalUS = math.MaxUint64 },
		func(s *DemandSignal) { s.UsageUS = math.MaxUint64 },
		func(s *DemandSignal) { s.PressureSomeTotalUS = span/1000 + 1 },
	} {
		var trend demandTrend
		for i := 0; i < 4; i++ {
			s, err := demandBounds(10000, span, span, 500)
			if err != nil {
				t.Fatal(err)
			}
			s.Periods = 20
			s.PressureSomeTotalUS = 5
			if i == 2 {
				damage(&s)
			}
			trend.record(demandThresholds(), &s)
			if s.Kind != DemandHold || (i == 2 && s.WindowMillis != 0) || (i == 3 && s.WindowMillis != 2000) {
				t.Fatalf("invalid interval reused %+v", s)
			}
		}
	}
}
func TestCPUWaitDoesNotTriggerGrowth(t *testing.T) {
	for _, usage := range []uint64{10000, 800000} {
		var trend demandTrend
		for i := 0; i < 2; i++ {
			s, err := demandBounds(usage, 2000000000, 2000000000, 500)
			if err != nil {
				t.Fatal(err)
			}
			s.Periods = 20
			s.PressureSomeTotalUS = 1000000
			trend.record(demandThresholds(), &s)
			if (s.Kind == DemandHigh) != (usage == 800000 && i == 1) || s.Kind == DemandLow {
				t.Fatalf("pressure confused with demand %+v", s)
			}
		}
	}
}
