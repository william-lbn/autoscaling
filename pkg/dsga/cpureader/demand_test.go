package cpureader

import (
	"encoding/json"
	"math"
	"testing"
	"time"
)

// 只测生产公式、区间与配置边界。这里没有 Runner、VM、协议回执或执行资格。
func demandThresholds() DemandConfig {
	return DemandConfig{
		SampleIntervalSeconds: 2, MaximumSampleGapSeconds: 5, MaximumReadSeconds: 1,
		GrowWindowSeconds: 4, ShrinkWindowSeconds: 6, CooldownSeconds: 3,
		GrowThresholdPermille: 800, ShrinkThresholdPermille: 200,
	}
}

func TestDemandConfigLimits(t *testing.T) {
	c := demandThresholds()
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	data, err := json.Marshal(c)
	if err != nil || string(data) != `{"sampleIntervalSeconds":2,"maximumSampleGapSeconds":5,"maximumReadSeconds":1,"growWindowSeconds":4,"shrinkWindowSeconds":6,"cooldownSeconds":3,"growThresholdPermille":800,"shrinkThresholdPermille":200}` {
		t.Fatalf("unexpected demand configuration %s (%v)", data, err)
	}
	largest := DemandConfig{
		SampleIntervalSeconds: 60, MaximumSampleGapSeconds: 300, MaximumReadSeconds: 12,
		GrowWindowSeconds: 3600, ShrinkWindowSeconds: 86400, CooldownSeconds: 86400,
		GrowThresholdPermille: 1000, ShrinkThresholdPermille: 999,
	}
	if err := largest.Validate(); err != nil {
		t.Fatal(err)
	}
	for i, change := range []func(*DemandConfig){
		func(p *DemandConfig) { p.SampleIntervalSeconds = 0 },
		func(p *DemandConfig) { p.SampleIntervalSeconds = ^uint(0) },
		func(p *DemandConfig) { p.MaximumReadSeconds = 0 },
		func(p *DemandConfig) { p.MaximumReadSeconds = ^uint(0) },
		func(p *DemandConfig) { p.MaximumSampleGapSeconds = p.SampleIntervalSeconds + 2*p.MaximumReadSeconds },
		func(p *DemandConfig) { p.MaximumSampleGapSeconds = 301 },
		func(p *DemandConfig) { p.GrowWindowSeconds = p.SampleIntervalSeconds - 1 },
		func(p *DemandConfig) { p.ShrinkWindowSeconds = p.GrowWindowSeconds },
		func(p *DemandConfig) { p.ShrinkWindowSeconds = 86401 },
		func(p *DemandConfig) { p.CooldownSeconds = 1 },
		func(p *DemandConfig) { p.CooldownSeconds = 86401 },
		func(p *DemandConfig) { p.GrowThresholdPermille = 1001 },
		func(p *DemandConfig) { p.ShrinkThresholdPermille = p.GrowThresholdPermille },
		func(p *DemandConfig) { p.ShrinkThresholdPermille = 0 },
	} {
		invalid := c
		change(&invalid)
		if invalid.Validate() == nil {
			t.Fatalf("accepted invalid bound %d", i)
		}
	}
}

func TestDemandBoundsUsePhysicalQuota(t *testing.T) {
	sec := uint64(time.Second)
	for _, v := range []struct {
		usage, short, long         uint64
		quota                      uint32
		low, high, perLow, perHigh uint64
	}{
		{0, sec, sec, 500, 0, 0, 0, 0},
		{800000, 2 * sec, 2 * sec, 500, 400, 400, 800, 800},
		{799999, 2 * sec, 2 * sec, 500, 399, 400, 799, 800},
		{200001, 2 * sec, 2 * sec, 500, 100, 101, 200, 201},
		{800000, 2 * sec, 3 * sec, 500, 266, 400, 533, 800},
		{200000, sec, 2 * sec, 2000, 100, 200, 50, 100},
		{20000000000, 300 * sec, 300 * sec, 64000, 66666, 66667, 1041, 1042},
	} {
		s, err := demandBounds(v.usage, v.short, v.long, v.quota)
		if err != nil || s.LowerMillicores != v.low || s.UpperMillicores != v.high ||
			s.LowerPermille != v.perLow || s.UpperPermille != v.perHigh {
			t.Fatalf("unexpected bounds for %v: %+v (%v)", v, s, err)
		}
	}
}

func TestDemandWideRatioAndCounterPrecision(t *testing.T) {
	const m = uint64(math.MaxUint64)
	v, err := demandRatio(m, m, m, true)
	if err != nil || v != m {
		t.Fatal("exact wide quotient lost")
	}
	for _, v := range [][3]uint64{{1, 1, 0}, {m, m, 1}, {m - 1, m - 1, m - 2}} {
		if _, err := demandRatio(v[0], v[1], v[2], true); err == nil {
			t.Fatal("accepted zero divisor, quotient or ceiling overflow")
		}
	}
	if _, err := demandBounds(1, 1, m, 2); err == nil {
		t.Fatal("accepted denominator overflow")
	}
	s, err := demandBounds(m, uint64(time.Second), uint64(time.Second), 10)
	if err != nil || s.LowerPermille != m/10 || s.UpperPermille != m/10+1 {
		t.Fatal("large counter wrapped or rounded toward threshold")
	}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil || string(fields["usageUS"]) != `"18446744073709551615"` ||
		string(fields["quotaMillicores"]) != "10" {
		t.Fatal("lossy JSON evidence")
	}
}

func TestDemandClockRequiresConsecutiveWindows(t *testing.T) {
	var d demandClock
	c := demandThresholds()
	const min = 2 * time.Second
	const span = min + 300*time.Millisecond
	if err := d.advance(c, uint64(10*time.Second), min, span); err != nil {
		t.Fatal(err)
	}
	if err := d.advance(c, uint64(12200*time.Millisecond), min, span); err != nil {
		t.Fatal(err)
	}
	last := d
	for _, end := range []uint64{0, 12100, 12200, 14199, 14400, 14501, 17500} {
		if err := d.advance(c, end*uint64(time.Millisecond), min, span); err == nil || d != last {
			t.Fatal("reused, reversed or inconsistent sampling brackets")
		}
	}
	if err := d.advance(c, uint64(14300*time.Millisecond), min, span); err != nil {
		t.Fatal(err)
	}
	if err := d.advance(c, uint64(18*time.Second), min, 6*time.Second); err == nil {
		t.Fatal("excessive sample gap")
	}
}

func TestDemandPressureClearsLowWindow(t *testing.T) {
	c := demandThresholds()
	elapsed := uint64(2 * time.Second)
	for i, block := range []func(*DemandSignal){
		func(s *DemandSignal) { s.ThrottledPeriods++ },
		func(s *DemandSignal) { s.ThrottledUS++ },
		func(s *DemandSignal) { s.PressureSomeTotalUS++ },
		func(s *DemandSignal) { s.UpperPermille++ },
	} {
		var trend demandTrend
		for tick := 1; tick <= 6; tick++ {
			s, err := demandBounds(200000, elapsed, elapsed, 500)
			if err != nil {
				t.Fatal(err)
			}
			if tick == 3 {
				block(&s)
			}
			trend.record(c, &s)
			if tick < 6 && s.Kind != DemandHold || tick == 3 && s.WindowMillis != 0 || tick == 6 && s.Kind != DemandLow {
				t.Fatalf("veto %d, interval %d: %+v", i, tick, s)
			}
		}
	}
}

func TestDemandSustainedBoundAndCooldown(t *testing.T) {
	var trend demandTrend
	c := demandThresholds()
	elapsed := uint64(2 * time.Second)
	for i, step := range []struct {
		usage, maxNS     uint64
		kind, reason     string
		window, cooldown uint32
	}{
		{800000, elapsed, DemandHold, "high_window", 2000, 0},
		{800000, elapsed + 1, DemandHold, "no_confirmed_threshold", 0, 0},
		{800000, elapsed, DemandHold, "high_window", 2000, 0},
		{800000, elapsed, DemandHigh, "high_sustained", 4000, 3000},
		{800000, elapsed, DemandHold, "cooldown", 0, 1000},
		{0, elapsed, DemandHold, "cooldown", 0, 0},
		{0, elapsed, DemandHold, "low_window", 2000, 0},
		{800000, elapsed, DemandHold, "high_window", 2000, 0},
		{800000, elapsed, DemandHigh, "high_sustained", 4000, 3000},
	} {
		s, err := demandBounds(step.usage, elapsed, step.maxNS, 500)
		if err != nil {
			t.Fatal(err)
		}
		trend.record(c, &s)
		if s.Kind != step.kind || s.Reason != step.reason || s.WindowMillis != step.window || s.CooldownRemainingMillis != step.cooldown {
			t.Fatalf("interval %d: %+v", i, s)
		}
	}
}

func TestDemandInterruptedReadRetainsCooldown(t *testing.T) {
	var w DemandWindow
	c := demandThresholds()
	next := func() DemandSignal {
		s := DemandSignal{LowerPermille: uint64(c.GrowThresholdPermille), ElapsedMinNS: uint64(2 * time.Second)}
		w.trend.record(c, &s)
		return s
	}
	if next().Kind != DemandHold || next().Kind != DemandHigh {
		t.Fatal("did not observe sustained pressure")
	}
	if _, err := w.Evaluate(c, UsageInterval{}); err == nil {
		t.Fatal("accepted an absent observation")
	}
	w.ResetBaseline()
	if s := next(); s.Kind != DemandHold || s.CooldownRemainingMillis != 1000 || s.WindowMillis != 0 {
		t.Fatal(s)
	}
	w.ResetBaseline()
	if s := next(); s.Reason != "cooldown" || s.WindowMillis != 0 {
		t.Fatal(s)
	}
	if next().Kind != DemandHold {
		t.Fatal("crossed the interrupted interval")
	}
	w.ResetBaseline()
	if next().Kind != DemandHold || next().Kind != DemandHigh {
		t.Fatal("pressure must accumulate from scratch")
	}
}

func TestDemandMissingInputIsUnknown(t *testing.T) {
	var w DemandWindow
	if s, err := w.Evaluate(demandThresholds(), UsageInterval{}); err == nil || s != (DemandSignal{}) {
		t.Fatal("missing measurement treated as a CPU signal")
	}
}
