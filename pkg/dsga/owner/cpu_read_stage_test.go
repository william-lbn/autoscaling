package owner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
)

func TestCPUReadPlanUsesOnlyRealBalance(t *testing.T) {
	cfg := CPUSamplingBudgetConfig{MaxConcurrent: 1, MinStartIntervalSeconds: 1, BusinessReserveTokens: 4}
	b, err := NewCPUSamplingBudget(8, 24, samplingDemandLimits(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Now()
	if b.sampleStartDelay(now, true) != 0 || !b.work.AllowN(now, 4) {
		t.Fatal("unexpected cold start")
	}
	if b.sampleStartDelay(now, true) != 500*time.Millisecond || b.sampleStartDelay(now, false) != 250*time.Millisecond {
		t.Fatal("estimate did not include both fences, both frames and optional review")
	}
	if b.work.TokensAt(now) != 20 || b.sampleStartDelay(now.Add(time.Second), true) != 0 {
		t.Fatal("estimate reserved or consumed future work")
	}
}
func TestCPUReadCannotBorrowOrExtendSlot(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	ctx, release, ok := b.TryAcquire(context.Background())
	if !ok {
		t.Fatal("acquire")
	}
	defer release()
	if !b.TryAccept() || b.beginSample(ctx, true) != errCPUSamplingBusy || ctx.Err() != nil {
		t.Fatal("deadline not respected")
	}
	if b.Wait(ctx) != nil || b.Wait(ctx) != errCPUSamplingBusy || !b.TryAccept() {
		t.Fatal("business reserve changed")
	}
}
func TestCPUReadCancellationPrecedesPlan(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if b.beginSample(ctx, true) != context.Canceled {
		t.Fatal("canceled request was scheduled")
	}
}
func TestCPUReadFailureDiscardsHistory(t *testing.T) {
	var events []CPUDemandObservation
	m := &cpuMonitor{previous: &cpuPoint{approvalUID: "old"}, observe: func(o CPUDemandObservation) { events = append(events, o) }}
	now := time.Now()
	p := cpuPoint{sample: &cpureader.UsageSample{}, started: now.Add(-time.Millisecond), completed: now}
	p = p.failed("owner_after", errors.Join(errors.New("sensitive detail"), errCPUSamplingBusy))
	m.accept(p, now)
	m.accept(p, now)
	if m.previous != nil || p.sample != nil || len(events) != 1 || events[0].ResetReason != "cpu_read_owner_after_budget" || events[0].Signal != nil {
		t.Fatal("failure lost or stale interval survived")
	}
	m.accept(p.failed("approval", context.DeadlineExceeded), now)
	if len(events) != 2 || events[1].ResetReason != "cpu_read_approval_deadline" {
		t.Fatal("a different error was hidden")
	}
}
func TestCPUReadMissingOwnerReleasesTurn(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	m := &cpuMonitor{budget: b, config: b.demand}
	m.start(context.Background(), nil, nil, cpuScope{})
	p := <-m.pending
	m.cancel()
	if b.inUse != 0 || p.sample != nil || p.readFailure != "cpu_read_owner_before_leadership" {
		t.Fatal("missing ownership was not fenced")
	}
}
