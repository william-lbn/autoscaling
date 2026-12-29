package owner

import (
	"context"
	"errors"
	"math"
	"sync"
	"testing"
	"time"
)

func TestCPUSamplingReserveTracksActualBurst(t *testing.T) {
	d := samplingDemandLimits()
	c := CPUSamplingBudgetConfig{BusinessReserveTokens: 3, MaxConcurrent: 1, MinStartIntervalSeconds: 1}
	if err := c.Validate(d); err != nil {
		t.Fatal(err)
	}
	for _, qps := range []float32{0, -1, float32(math.Inf(1)), float32(math.NaN())} {
		if _, err := NewCPUSamplingBudget(qps, 4, d, c); err == nil {
			t.Fatal("unbounded or invalid business rate", qps)
		}
	}
	for _, burst := range []int{-1, 0, 2, 3} {
		if _, err := NewCPUSamplingBudget(1, burst, d, c); err == nil {
			t.Fatal("reserve must fit the actual business burst", burst)
		}
	}
	b, err := NewCPUSamplingBudget(1.0/3600, 4, d, c)
	if err != nil {
		t.Fatal(err)
	}
	read, release, ok := b.TryAcquire(t.Context())
	if !ok {
		t.Fatal("missing permit")
	}
	defer release()
	if err := b.Wait(read); err != nil || !errors.Is(b.Wait(read), errCPUSamplingBusy) {
		t.Fatal("optional calls crossed their remaining balance", err)
	}
	for range c.BusinessReserveTokens {
		if !b.TryAccept() {
			t.Fatal("unavailable business reserve")
		}
	}
	if b.TryAccept() {
		t.Fatal("extra work capacity")
	}
}

func TestCPUSamplingReserveGivesWayToBusiness(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	read, release, ok := b.TryAcquire(t.Context())
	if !ok {
		t.Fatal("missing permit")
	}
	defer release()
	// Enter the same read lock held across an ordinary business reservation.
	// Even a full bucket cannot be debited while this section is active.
	b.gate.RLock()
	err := b.Wait(read)
	b.gate.RUnlock()
	if !errors.Is(err, errCPUSamplingBusy) {
		t.Fatal("reader did not yield to business", err)
	}
	if b.Wait(read) != nil || b.Wait(read) != nil || !errors.Is(b.Wait(read), errCPUSamplingBusy) {
		t.Fatal("blocked request consumed credit or permitted overspending")
	}
	if !b.TryAccept() || b.TryAccept() {
		t.Fatal("unexpected remaining business balance")
	}
}

func TestCPUSamplingReserveConcurrentDebits(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	read, release, ok := b.TryAcquire(t.Context())
	if !ok {
		t.Fatal("missing permit")
	}
	defer release()
	start := make(chan struct{})
	results := make(chan error, 24)
	var group sync.WaitGroup
	for range cap(results) {
		group.Add(1)
		go func() {
			defer group.Done()
			<-start
			results <- b.Wait(read)
		}()
	}
	close(start)
	group.Wait()
	close(results)
	spent := 0
	for err := range results {
		if err == nil {
			spent++
		} else if !errors.Is(err, errCPUSamplingBusy) {
			t.Fatal(err)
		}
	}
	if spent == 0 || spent > 2 {
		t.Fatal("reserve violated under contention", spent)
	}
	for range 3 - spent {
		if !b.TryAccept() {
			t.Fatal("lost work capacity")
		}
	}
	if b.TryAccept() {
		t.Fatal("additional token bucket")
	}
}

func TestCPUSamplingReleaseRevokesDetachedRead(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	read, release, ok := b.TryAcquire(t.Context())
	if !ok {
		t.Fatal("missing permit")
	}
	detached := context.WithoutCancel(read)
	release()
	if !errors.Is(b.Wait(detached), context.Canceled) {
		t.Fatal("detached request outlived its slot")
	}
	for range 3 {
		if !b.TryAccept() {
			t.Fatal("revoked request consumed a token")
		}
	}
}

func TestCPUSamplingTurnsRemainFIFO(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	b.order.Lock()
	defer b.order.Unlock()
	first, second, third := &cpuSamplingTurn{}, &cpuSamplingTurn{}, &cpuSamplingTurn{}
	now := time.Now()
	if !b.admitLocked(now, first, nil) {
		t.Fatal("initial admission")
	}
	b.releaseSlot()
	if b.admitLocked(now, second, nil) || b.admitLocked(now, third, nil) ||
		b.admitLocked(now, second, nil) || b.waiting.Len() != 2 {
		t.Fatal("cooldown bypass or duplicate turn")
	}
	// The previous winner always arrives first. It must yield to each
	// monitor that missed a slot, even at the exact next start boundary.
	for i, want := range []*cpuSamplingTurn{second, third, first} {
		now = b.nextStart
		if b.admitLocked(now, nil, nil) || b.admitLocked(now, first, nil) != (want == first) {
			t.Fatal("previous owner or anonymous attempt overtook a live turn", i)
		}
		if want != first && !b.admitLocked(now, want, nil) {
			t.Fatal("head lost its turn", i)
		}
		if want.element != nil || b.inUse != 1 {
			t.Fatal("slot accounting", i)
		}
		b.releaseSlot()
	}
	if b.waiting.Len() != 0 || b.inUse != 0 {
		t.Fatal("stale waiting monitor")
	}
}

func TestCPUSamplingTurnsDropAbsentOwners(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	now := time.Now()
	departed, silent, active := &cpuSamplingTurn{}, &cpuSamplingTurn{}, &cpuSamplingTurn{}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	b.order.Lock()
	defer b.order.Unlock()
	if !b.admitLocked(now, nil, nil) || b.admitLocked(now, departed, ctx.Done()) ||
		b.admitLocked(now, silent, nil) || b.admitLocked(now, active, nil) {
		t.Fatal("unexpected initial availability")
	}
	b.releaseSlot()
	cancel()
	if b.admitLocked(b.nextStart, active, nil) || departed.element != nil {
		t.Fatal("cancelled head retained a place or skipped the next owner")
	}
	if !b.admitLocked(silent.expires, active, nil) || silent.element != nil || b.waiting.Len() != 0 {
		t.Fatal("silent monitor blocked a fresh owner")
	}
	b.releaseSlot()
}

func TestCPUSamplingTurnsWithdrawOnInvalidation(t *testing.T) {
	b := testCPUSamplingBudget(t, samplingDemandLimits())
	_, release, ok := b.TryAcquire(t.Context())
	if !ok {
		t.Fatal("initial admission")
	}
	defer release()
	for _, stop := range []bool{true, false} {
		m := &cpuMonitor{budget: b, turn: &cpuSamplingTurn{}}
		if _, _, ok := b.tryAcquire(t.Context(), m.turn); ok || b.waiting.Len() != 1 {
			t.Fatal("missing waiting turn")
		}
		if stop {
			m.stop()
		} else {
			m.invalidate()
		}
		if b.waiting.Len() != 0 || m.turn.element != nil || b.inUse != 1 {
			t.Fatal("monitor cleanup affected an active read or retained a turn")
		}
	}
}
