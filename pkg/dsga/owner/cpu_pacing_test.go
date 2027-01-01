package owner

import (
	"context"
	"errors"
	"testing"
	"time"
)

func newPacedBudget(t *testing.T, rate float32, burst int, reserve uint) (*CPUSamplingBudget, context.Context, func()) {
	t.Helper()
	b, err := NewCPUSamplingBudget(rate, burst, samplingDemandLimits(), CPUSamplingBudgetConfig{MaxConcurrent: 1, MinStartIntervalSeconds: 1, BusinessReserveTokens: reserve})
	if err != nil {
		t.Fatal(err)
	}
	read, release, ok := b.TryAcquire(context.Background())
	if !ok {
		t.Fatal("missing original slot")
	}
	t.Cleanup(release)
	return b, read, release
}

// The first read consumes the last surplus token. More reads than the entire
// burst can succeed in the same bounded turn without spending the reserve.
func TestCPUPacingAcrossFrames(t *testing.T) {
	b, read, _ := newPacedBudget(t, 80, 4, 3)
	collector := cpuSurplusRead(read)
	start := time.Now()
	for i := 0; i < 20; i++ {
		if err := b.Wait(collector); err != nil {
			t.Fatal(i, err)
		}
		if b.work.Tokens() < 3 {
			t.Fatal("reserve spent")
		}
	}
	if time.Since(start) < 19*time.Second/80 {
		t.Fatal("surplus was not replenished")
	}
	if !b.work.AllowN(time.Now(), 3) {
		t.Fatal("missing business tokens")
	}
}
func TestCPUPacingActionDoesNotWait(t *testing.T) {
	b, read, _ := newPacedBudget(t, 2, 3, 1)
	c := cpuSurplusRead(read)
	if err := b.Wait(c); err != nil {
		t.Fatal(err)
	}
	// Business may consume from the same bucket after the first observation.
	if !b.TryAccept() {
		t.Fatal("blocked ordinary call")
	}
	if !errors.Is(b.Wait(read), errCPUSamplingBusy) || !b.TryAccept() {
		t.Fatal("action borrowed capacity")
	}
}
func TestCPUPacingNoFutureReservation(t *testing.T) {
	b, read, _ := newPacedBudget(t, 1, 3, 2)
	c, cancel := context.WithTimeout(cpuSurplusRead(read), 50*time.Millisecond)
	defer cancel()
	if !b.TryAccept() {
		t.Fatal("missing initial capacity")
	}
	if !errors.Is(b.Wait(c), errCPUSamplingBusy) || !b.work.AllowN(time.Now(), 2) {
		t.Fatal("failed observation changed business tokens")
	}
}
func TestCPUPacingCancellationReleasesNoCredit(t *testing.T) {
	b, read, release := newPacedBudget(t, 1, 2, 1)
	if !b.TryAccept() {
		t.Fatal("one debit")
	}
	collector, cancel := context.WithCancel(cpuSurplusRead(read))
	defer cancel()
	started := make(chan struct{})
	result := make(chan error, 1)
	b.gate.RLock()
	go func() { close(started); result <- b.Wait(collector) }()
	<-started
	cancel()
	select {
	case err := <-result:
		if !errors.Is(err, context.Canceled) {
			t.Error(err)
		}
	case <-time.After(time.Second):
		t.Error("reader waited for the business gate")
	}
	b.gate.RUnlock()
	if b.inUse != 1 {
		t.Fatal("a child released the owner slot")
	}
	release()
	if b.inUse != 0 || !b.TryAccept() || b.TryAccept() {
		t.Fatal("release minted tokens")
	}
}
func TestCPUPacingWrongOwner(t *testing.T) {
	_, read, _ := newPacedBudget(t, 1, 2, 1)
	other, _, _ := newPacedBudget(t, 1, 2, 1)
	if !errors.Is(other.Wait(cpuSurplusRead(read)), errCPUSamplingBusy) || other.work.Tokens() != 2 {
		t.Fatal("foreign permit")
	}
}
func TestCPUPacingReleasedTurnCannotDetach(t *testing.T) {
	b, read, release := newPacedBudget(t, 10, 3, 1)
	detached, stop := context.WithTimeout(context.WithoutCancel(cpuSurplusRead(read)), time.Minute)
	defer stop()
	release()
	if !errors.Is(b.Wait(detached), context.Canceled) || b.work.Tokens() != 3 {
		t.Fatal("detached permit survived")
	}
}
func TestCPUPacingBusyGateNeverDebits(t *testing.T) {
	b, read, _ := newPacedBudget(t, 4, 3, 1)
	permit := read.Value(cpuSamplingKey{}).(cpuSamplingPermit)
	b.gate.RLock()
	defer b.gate.RUnlock()
	delay, err := b.debitSurplus(read, permit)
	if !errors.Is(err, errCPUSamplingBusy) || delay != time.Second/4 || b.work.Tokens() != 3 {
		t.Fatal("gate contention")
	}
}
func TestCPUPacingDelayUsesDeficit(t *testing.T) {
	b, read, _ := newPacedBudget(t, 1, 4, 3)
	permit := read.Value(cpuSamplingKey{}).(cpuSamplingPermit)
	if !b.work.AllowN(time.Now(), 4) {
		t.Fatal("setup")
	}
	d, err := b.debitSurplus(read, permit)
	if !errors.Is(err, errCPUSamplingBusy) || d <= 3*time.Second || d > 4*time.Second {
		t.Fatal("wrong deficit", d, err)
	}
}
