package owner

import (
	"context"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
)

func TestCPUCadenceOnlyNewIdleRead(t *testing.T) {
	results := make(chan cpuPoint, 1)
	m := &cpuMonitor{pending: results}
	if m.idleRead(true, true, nil) != results || m.idleRead(true, true, results) != nil {
		t.Fatal("must offer only the first wait for this read")
	}
	if m.idleRead(false, true, nil) != nil || m.idleRead(true, false, nil) != nil {
		t.Fatal("moved an active or admission lease deadline")
	}
}

func TestCPUCadenceNoWaitWhileDraining(t *testing.T) {
	var m *cpuMonitor
	if m.idleRead(true, true, nil) != nil {
		t.Fatal("disabled owner")
	}
	m = &cpuMonitor{pending: make(chan cpuPoint, 1), invalidated: true}
	if m.idleRead(true, true, nil) != nil {
		t.Fatal("accepted cancelled read")
	}
	m.invalidated = false
	m.slot = &cpuApplySlot{}
	if m.idleRead(true, true, nil) != nil {
		t.Fatal("overlapped write permit")
	}
}

func TestCPUCadenceFirstPointOwnedOnce(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	points := make(chan cpuPoint, 1)
	now := time.Now()
	scope := cpuScope{epoch: 1, generation: 2}
	points <- cpuPoint{scope: scope, sample: &cpureader.UsageSample{}, started: now.Add(-time.Millisecond), completed: now}
	var obs []CPUDemandObservation
	m := &cpuMonitor{pending: points, cancel: cancel, scope: scope, interval: time.Second, maxAge: time.Second, config: samplingDemandLimits(),
		observe: func(o CPUDemandObservation) { obs = append(obs, o) }}
	p := <-m.idleRead(true, true, nil)
	if m.take(context.Background(), scope, p, now) != nil || m.previous == nil ||
		m.pending != nil || m.cancel != nil || ctx.Err() == nil || m.idleRead(true, true, nil) != nil ||
		len(obs) != 1 || obs[0].Signal != nil || obs[0].ResetReason != "awaiting_second_observation" {
		t.Fatal("first observation must not create a signal or retain a collector")
	}
	if !m.next.Equal(now.Add(m.interval)) {
		t.Fatal("receipt time changed cadence")
	}
}

func TestCPUCadenceLostTurnDropsPoint(t *testing.T) {
	scope := cpuScope{epoch: 1, generation: 1}
	other := cpuScope{epoch: 2, generation: 1}
	for _, v := range []struct {
		live, reported   cpuScope
		stopped, invalid bool
	}{
		{other, scope, false, false}, {scope, other, false, false}, {scope, scope, true, false}, {scope, scope, false, true},
	} {
		ctx, cancel := context.WithCancel(context.Background())
		if v.stopped {
			cancel()
		}
		m := &cpuMonitor{scope: scope, previous: &cpuPoint{}, pending: make(chan cpuPoint), invalidated: v.invalid, cancel: func() {},
			observe: func(CPUDemandObservation) { t.Fatal("published after invalidation") }}
		e := m.take(ctx, v.live, cpuPoint{scope: v.reported, completed: time.Now()}, time.Now())
		cancel()
		if e != nil || m.previous != nil || m.pending != nil || m.cancel != nil {
			t.Fatal("old owner escaped")
		}
	}
}

func TestCPUCadenceNoExpiredCarryover(t *testing.T) {
	now := time.Now()
	var reason string
	m := &cpuMonitor{cancel: func() {}, interval: time.Minute, previous: &cpuPoint{}, maxAge: time.Second, config: samplingDemandLimits(),
		observe: func(o CPUDemandObservation) { reason = o.ResetReason }}
	p := cpuPoint{started: now.Add(-3 * time.Second), completed: now.Add(-2 * time.Second), sample: &cpureader.UsageSample{}}
	if m.take(context.Background(), m.scope, p, now) != nil || m.previous != nil || reason != "unconfirmed_cpu_read" ||
		!m.next.Equal(p.completed.Add(m.interval)) {
		t.Fatal("stale handoff refreshed evidence")
	}
}

func TestCPUCadenceReleaseInvalidatedAction(t *testing.T) {
	n := 0
	p := cpuPoint{slot: &cpuApplySlot{release: func() { n++ }}, completed: time.Now()}
	m := &cpuMonitor{invalidated: true, previous: &cpuPoint{}, pending: make(chan cpuPoint)}
	e := m.take(context.Background(), m.scope, p, time.Now())
	if m.slot != p.slot || m.previous != nil || m.pending != nil || e != nil || n != 0 {
		t.Fatal("slot not transferred to owner")
	}
	m.finishSample(nil, e, time.Time{})
	m.stop()
	if n != 1 {
		t.Fatal("permit leaked or released twice")
	}
}

func TestCPUCadenceReadErrorIsNotDemand(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	now := time.Now()
	var reason string
	m := &cpuMonitor{previous: &cpuPoint{}, cancel: cancel, observe: func(o CPUDemandObservation) { reason = o.ResetReason }}
	p := (cpuPoint{completed: now}).failed("owner_after", errCPUSamplingBusy)
	if m.take(context.Background(), m.scope, p, now) != nil || reason != "cpu_read_owner_after_budget" || ctx.Err() == nil || m.previous != nil {
		t.Fatal("incomplete evidence escaped")
	}
}
