package owner

import (
	"context"
	"errors"
	"sync"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
)

func samplingDemandLimits() cpureader.DemandConfig {
	return cpureader.DemandConfig{
		SampleIntervalSeconds: 6, MaximumReadSeconds: 5, MaximumSampleGapSeconds: 18,
		GrowWindowSeconds: 12, ShrinkWindowSeconds: 36, CooldownSeconds: 18,
		GrowThresholdPermille: 750, ShrinkThresholdPermille: 150,
	}
}

func testCPUSamplingBudget(t *testing.T, d cpureader.DemandConfig) *CPUSamplingBudget {
	t.Helper()
	// With this actual rate the read deadline expires first, long before
	// replenishment can hide a debit or an overdrawn reserve.
	b, err := NewCPUSamplingBudget(1.0/3600, 3, d, CPUSamplingBudgetConfig{
		BusinessReserveTokens: 1,
		MaxConcurrent:         1, MinStartIntervalSeconds: d.SampleIntervalSeconds,
	})
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func TestCPUSamplingBudgetBounds(t *testing.T) {
	d := samplingDemandLimits()
	cfg := CPUSamplingBudgetConfig{MaxConcurrent: 2, MinStartIntervalSeconds: 3, BusinessReserveTokens: 1}
	b, err := NewCPUSamplingBudget(1, 2, d, cfg)
	if err != nil || !b.Matches(d, cfg) || b.work.Burst() != 2 || b.QPS() != 1 {
		t.Fatal("valid budget did not preserve the business limiter", err)
	}
	for _, bad := range []CPUSamplingBudgetConfig{
		{}, {MinStartIntervalSeconds: 1, BusinessReserveTokens: 1}, {MaxConcurrent: 1, BusinessReserveTokens: 1},
		{MaxConcurrent: 1, MinStartIntervalSeconds: d.SampleIntervalSeconds + 1, BusinessReserveTokens: 1},
		{MaxConcurrent: 3, MinStartIntervalSeconds: 3, BusinessReserveTokens: 1},
		{MaxConcurrent: 2, MinStartIntervalSeconds: 5, BusinessReserveTokens: 1},
		{MaxConcurrent: ^uint(0), MinStartIntervalSeconds: 1, BusinessReserveTokens: 1},
		{MaxConcurrent: 1, MinStartIntervalSeconds: ^uint(0), BusinessReserveTokens: 1},
		{MaxConcurrent: 1, MinStartIntervalSeconds: 1},
		{MaxConcurrent: 1, MinStartIntervalSeconds: 1, BusinessReserveTokens: ^uint(0)},
	} {
		if _, err := NewCPUSamplingBudget(1, 2, d, bad); err == nil || b.Matches(d, bad) {
			t.Fatal("invalid sampling limits", bad)
		}
	}
	d.MaximumReadSeconds = 0
	if cfg.Validate(d) == nil || b.Matches(d, cfg) {
		t.Fatal("invalid duration or changed demand contract")
	}
}

func TestCPUSamplingBudgetAdmission(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	if _, _, ok := b.TryAcquire(ctx); ok || !b.nextStart.IsZero() || b.inUse != 0 {
		t.Fatal("canceled caller consumed an admission")
	}
	b.mu.Lock()
	_, _, acquired := b.TryAcquire(context.Background())
	b.mu.Unlock()
	if acquired || !b.nextStart.IsZero() {
		t.Fatal("busy admission lock must decline immediately")
	}

	ctx, cancel = context.WithCancel(context.Background())
	defer cancel()
	read, release, ok := b.TryAcquire(ctx)
	if !ok {
		t.Fatal("first read denied")
	}
	defer release()
	next := b.nextStart
	deadline, bounded := read.Deadline()
	if !bounded || !next.Add(-time.Duration(b.config.MinStartIntervalSeconds)*time.Second).
		Add(time.Duration(b.demand.MaximumReadSeconds)*time.Second).Equal(deadline) {
		t.Fatal("read deadline not tied to admission")
	}
	cancel()
	if !errors.Is(b.Wait(read), context.Canceled) || b.inUse != 1 {
		t.Fatal("cancellation must stop requests but retain the in-flight slot until exit")
	}
	release()
	release()
	if b.inUse != 0 || !next.Equal(b.nextStart) {
		t.Fatal("release leaked a slot or refunded the start interval")
	}
	if _, _, ok := b.TryAcquire(context.Background()); ok {
		t.Fatal("cancellation permitted a new start before the process interval")
	}
}

func TestCPUSamplingBudgetConcurrent(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	start := make(chan struct{})
	releases := make(chan func(), 16)
	var group sync.WaitGroup
	for range cap(releases) {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			if _, release, ok := b.TryAcquire(context.Background()); ok {
				releases <- release
			}
		}()
	}
	close(start)
	group.Wait()
	if len(releases) != 1 || b.inUse != 1 {
		t.Fatal("concurrent owners did not share a single budget")
	}
	release := <-releases
	for range cap(releases) {
		group.Add(1)
		go func() {
			defer group.Done()
			release()
		}()
	}
	group.Wait()
	if b.inUse != 0 {
		t.Fatal("concurrent release must return exactly one slot")
	}
}

func TestCPUSamplingBudgetBusinessPriority(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	read, release, ok := b.TryAcquire(context.Background())
	if !ok {
		t.Fatal("first read denied")
	}
	defer release()
	other := testCPUSamplingBudget(t, samplingDemandLimits())
	if !errors.Is(other.Wait(read), errCPUSamplingBusy) {
		t.Fatal("sampling permit accepted by an unrelated work bucket")
	}
	if err := b.Wait(context.Background()); err != nil {
		t.Fatal("business wait changed", err)
	}
	child, cancel := context.WithCancel(read)
	defer cancel()
	if err := b.Wait(child); err != nil {
		t.Fatal("optional read did not consume the available surplus", err)
	}
	if !errors.Is(b.Wait(child), errCPUSamplingBusy) || !b.TryAccept() || b.TryAccept() {
		t.Fatal("optional read stole the business reserve or minted a token")
	}
	business, stop := context.WithTimeout(context.Background(), time.Second)
	defer stop()
	if err := b.Wait(business); err == nil || errors.Is(err, errCPUSamplingBusy) {
		t.Fatal("ordinary wait bypassed or was routed to optional admission", err)
	}
	release()
	if !errors.Is(b.Wait(child), context.Canceled) {
		t.Fatal("released observation context can still issue reads")
	}
}

func TestCPUObservationBudgetDenied(t *testing.T) {
	d := samplingDemandLimits()
	b := testCPUSamplingBudget(t, d)
	_, release, ok := b.TryAcquire(context.Background())
	if !ok {
		t.Fatal("first owner denied")
	}
	defer release()
	var got CPUDemandObservation
	m := &cpuMonitor{budget: b, config: d, previous: &cpuPoint{},
		interval: time.Duration(d.SampleIntervalSeconds) * time.Second, poll: time.Second,
		observe: func(obs CPUDemandObservation) { got = obs }}
	before := time.Now()
	m.start(context.Background(), nil, nil, cpuScope{epoch: 3})
	if m.pending != nil || m.cancel != nil || m.previous != nil || m.next.Before(before.Add(m.poll)) ||
		b.inUse != 1 || got.Signal != nil || got.Epoch != 3 || got.ResetReason != "cpu_sampling_budget_busy" {
		t.Fatal("denial retained evidence, scheduled a read or affected another owner")
	}
}

func TestCPUObservationBudgetReadFailure(t *testing.T) {
	// Session.checkSnapshot 对缺失 Session 直接返回 ErrLeadershipLost。
	// 运行真实本地错误出口，无需任何虚拟客户端或服务。
	for _, stop := range []bool{false, true} {
		b := testCPUSamplingBudget(t, samplingDemandLimits())
		m := &cpuMonitor{budget: b, config: b.demand}
		m.start(context.Background(), nil, nil, cpuScope{})
		if m.pending == nil || m.cancel == nil {
			t.Fatal("read not started")
		}
		if stop {
			m.stop()
		} else {
			p := <-m.pending
			m.cancel()
			if p.sample != nil || p.completed.IsZero() {
				t.Fatal("missing session produced a confirmed sample")
			}
		}
		if b.inUse != 0 || b.nextStart.IsZero() {
			t.Fatal("error or shutdown leaked a slot or refunded the interval")
		}
	}
}
