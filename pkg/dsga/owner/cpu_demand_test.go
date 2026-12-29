package owner

import (
	"context"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
)

// These checks exercise validation and cancellation only. An empty sample
// must never supply a usage interval, a quota or an action to any client.
func TestCPUObservationRequiresExplicitSelection(t *testing.T) {
	options := PGLoopOptions{PollInterval: time.Second}
	if m, err := newCPUMonitor(options); err != nil || m != nil {
		t.Fatal("implicit activation")
	}
	options.ObserveCPUDemand = func(CPUDemandObservation) { t.Fatal("unexpected observation") }
	if _, err := newCPUMonitor(options); err == nil {
		t.Fatal("callback without configuration")
	}
	config := cpureader.DemandConfig{SampleIntervalSeconds: 4, MaximumSampleGapSeconds: 7,
		MaximumReadSeconds: 1, GrowWindowSeconds: 8, ShrinkWindowSeconds: 24, CooldownSeconds: 12,
		GrowThresholdPermille: 700, ShrinkThresholdPermille: 150}
	options.CPUDemand = &config
	options.CPUSamplingBudget = testCPUSamplingBudget(t, config)
	if _, err := newCPUMonitor(options); err == nil {
		t.Fatal("missing trusted selection reader")
	}
	options.RuntimeSelection = func(context.Context) (*runtimeselection.Selection, error) {
		t.Fatal("configuration validation invoked selection reader")
		return nil, nil
	}
	options.CPUSamplingBudget = nil
	if _, err := newCPUMonitor(options); err == nil {
		t.Fatal("missing shared budget")
	}
	options.CPUSamplingBudget = testCPUSamplingBudget(t, config)
	m, err := newCPUMonitor(options)
	if err != nil || m == nil || m.maxAge != 2*time.Second || m.interval != 4*time.Second {
		t.Fatal("valid cadence rejected", err)
	}
	config.MaximumSampleGapSeconds = 6
	if m.gap != 7*time.Second || m.config.MaximumSampleGapSeconds != 7 {
		t.Fatal("mutable configuration")
	}
	if _, err := newCPUMonitor(options); err == nil {
		t.Fatal("gap too small")
	}
	config.MaximumSampleGapSeconds = 7
	options.PollInterval += time.Nanosecond
	if _, err := newCPUMonitor(options); err == nil {
		t.Fatal("polling exceeds available margin")
	}
	config.MaximumSampleGapSeconds = 15
	if _, err := newCPUMonitor(options); err == nil {
		t.Fatal("accepted a budget from a different policy")
	}
	options.CPUSamplingBudget = testCPUSamplingBudget(t, config)
	options.PollInterval = 5 * time.Second
	if _, err := newCPUMonitor(options); err == nil {
		t.Fatal("polling slower than sampling")
	}
	options.PollInterval = time.Second
	options.ObserveCPUDemand = nil
	if _, err := newCPUMonitor(options); err == nil {
		t.Fatal("unobserved sampling")
	}
}

func TestCPUObservationCancelsOnLostEligibility(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	completed := make(chan cpuPoint, 1)
	completed <- cpuPoint{}
	next := time.Now().Add(time.Second)
	m := &cpuMonitor{previous: &cpuPoint{}, cancel: cancel, pending: completed, next: next}
	m.tick(context.Background(), nil, false)
	if !m.invalidated || m.previous != nil || ctx.Err() == nil || !m.next.Equal(next) {
		t.Fatal("retained baseline or reset rate limit when eligibility changed")
	}
	m.stop()
	if len(completed) != 0 {
		t.Fatal("outstanding result after exit")
	}
}

func TestCPUObservationDiscardsUnconfirmedOrStalePoints(t *testing.T) {
	now := time.Now()
	for _, point := range []cpuPoint{
		{started: now.Add(-time.Millisecond), completed: now},
		{sample: &cpureader.UsageSample{}, started: now.Add(-3 * time.Second), completed: now.Add(-2500 * time.Millisecond)},
		{sample: &cpureader.UsageSample{}, started: now.Add(-1500 * time.Millisecond), completed: now},
		{sample: &cpureader.UsageSample{}, started: now, completed: now.Add(time.Nanosecond)},
	} {
		resets := 0
		m := &cpuMonitor{previous: &cpuPoint{}, maxAge: 2 * time.Second,
			config: cpureader.DemandConfig{MaximumReadSeconds: 1},
			observe: func(o CPUDemandObservation) {
				if o.Signal != nil || o.ResetReason != "unconfirmed_cpu_read" {
					t.Fatal("accepted unconfirmed sample")
				}
				resets++
			}}
		m.accept(point, now)
		m.accept(point, now)
		if m.previous != nil || resets != 1 {
			t.Fatal("old evidence retained or repeated reset")
		}
	}
}

func TestCPUObservationDiscardsRebinding(t *testing.T) {
	now := time.Now()
	for _, point := range []cpuPoint{
		{scope: cpuScope{generation: 1}},
		{scope: cpuScope{epoch: 1}},
		{generation: 1},
		{sequence: 1},
	} {
		point.sample = &cpureader.UsageSample{}
		point.started, point.completed = now.Add(-time.Millisecond), now
		m := &cpuMonitor{previous: &cpuPoint{}, maxAge: time.Second,
			config: cpureader.DemandConfig{MaximumReadSeconds: 1},
			observe: func(o CPUDemandObservation) {
				if o.Signal != nil || o.ResetReason != "owner_or_journal_changed" {
					t.Fatal("crossed source boundary")
				}
			}}
		m.accept(point, now)
		if m.previous != nil || m.lastReset != "owner_or_journal_changed" {
			t.Fatal("rebinding reused old point")
		}
	}
}
