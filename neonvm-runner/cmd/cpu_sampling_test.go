package main

import (
	"context"
	"errors"
	"testing"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
)

// No external sources are installed for the admission tests. These states
// must be rejected before any attempt to sample, recover or update a window.
func TestCPUSamplingRejectsUnsettledIntent(t *testing.T) {
	for _, input := range []struct {
		durable, pending bool
		generation       int64
	}{
		{false, false, 1},
		{true, true, 1},
		{true, false, 0},
		{true, false, -1},
		{true, false, 1}, // commitment verifier unavailable
	} {
		intent := cpuIntent{Pending: input.pending, Generation: input.generation}
		state := &managedCPU{durable: input.durable, intent: intent}
		span := &cpuReadbackSpan{}
		state.window.span.Store(span)
		if current, err := state.sampleUsage(t.Context()); current != nil || !errors.Is(err, errCPUUnconfirmed) ||
			state.writeEpoch != 0 || state.durable != input.durable || state.intent != intent || state.window.span.Load() != span {
			t.Fatalf("unconfirmed state changed: %+v", input)
		}
		// A start token predating a durability loss is unusable, independent
		// of the availability of an external source.
		start := cpuSampleStart{source: state.sourcesLocked()}
		if state.stillCurrent(t.Context(), start) != (input.durable && !input.pending && input.generation > 0) {
			t.Fatalf("wrong durability fence: %+v", input)
		}
	}
}

func TestCPUSamplingNeverWaitsForWriter(t *testing.T) {
	state := &managedCPU{durable: true, intent: cpuIntent{Generation: 1}}
	start := cpuSampleStart{source: state.sourcesLocked()}
	if !state.stillCurrent(t.Context(), start) {
		t.Fatal("initial fence unavailable")
	}
	state.mu.Lock()
	if _, ok := state.beginSample(t.Context()); ok || state.stillCurrent(t.Context(), start) {
		t.Fatal("reader crossed active writer")
	}
	state.mu.Unlock()
	state.sampling.Lock()
	if current, err := state.sampleUsage(t.Context()); current != nil || !errors.Is(err, errCPUUnconfirmed) {
		t.Fatal("overlapping reader admitted")
	}
	state.sampling.Unlock()
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if state.stillCurrent(ctx, start) {
		t.Fatal("cancelled request crossed final fence")
	}
}

func TestCPUSamplingRejectsConcurrentJournal(t *testing.T) {
	state, group, _ := managedCPUFixture()
	initial := state.intent
	get := state.getGuest
	state.getGuest = func(ctx context.Context) (vmv1.MilliCPU, int, error) {
		// A completed journal write during an external call can leave
		// generation, target and pending unchanged. It still invalidates the read.
		if !state.mu.TryLock() {
			t.Fatal("sampler held operation lock across Guest query")
		}
		err := state.saveLocked()
		state.mu.Unlock()
		if err != nil {
			t.Fatal(err)
		}
		return get(ctx)
	}
	if current, err := state.sampleUsage(t.Context()); current != nil || !errors.Is(err, errCPUUnconfirmed) ||
		state.intent != initial || !state.durable || state.writeEpoch != 1 || len(group.writes) != 0 {
		t.Fatal("sample survived concurrent journal mutation")
	}
}

func TestCPUSamplingPreservesReadback(t *testing.T) {
	state, group, _ := managedCPUFixture()
	intent := state.intent
	span := &cpuReadbackSpan{}
	state.window.span.Store(span)
	verify := state.verifyCommitment
	state.verifyCommitment = func(ctx context.Context) (runnercpu.NodeCommitment, error) {
		if !state.mu.TryLock() {
			t.Fatal("sampler held operation lock across commitment query")
		}
		state.mu.Unlock()
		return verify(ctx)
	}
	current, err := state.sampleUsage(t.Context())
	if err != nil || current == nil || current.Managed == nil || current.Managed.Pending ||
		current.Usage.UsageUS == nil || *current.Usage.UsageUS != 100 || uint32(current.VCPUs) != intent.TargetMillicores {
		t.Fatalf("counter not tied to the original read: %v", err)
	}
	group.files["cpu.max"] = "100000 100000"
	if current, err := state.sampleUsage(t.Context()); current != nil || err == nil {
		t.Fatal("accepted quota drift")
	}
	if !state.durable || state.intent != intent || state.window.span.Load() != span || state.writeEpoch != 0 || len(group.writes) != 0 {
		t.Fatal("optional read reconciled the original journal or touched the diagnostic window")
	}
	state.verifyCommitment = verify
	if current, _, err := state.observe(); err != nil || !current.Managed.Pending || !state.intent.Pending || state.writeEpoch != 1 {
		t.Fatalf("ordinary read did not reconcile drift: %v", err)
	}
}

func TestCPUSamplingCancelsReads(t *testing.T) {
	for _, stage := range []string{"before", "commitment", "guest"} {
		state, group, _ := managedCPUFixture()
		ctx, cancel := context.WithCancel(t.Context())
		if stage == "before" {
			cancel()
		}
		commits, guests := 0, 0
		verify, get := state.verifyCommitment, state.getGuest
		state.verifyCommitment = func(read context.Context) (runnercpu.NodeCommitment, error) {
			commits++
			if stage == "commitment" {
				cancel()
				if read.Err() == nil {
					t.Fatal("commitment detached from request")
				}
			}
			return verify(read)
		}
		state.getGuest = func(read context.Context) (vmv1.MilliCPU, int, error) {
			guests++
			cancel()
			if read.Err() == nil {
				t.Fatal("Guest query detached from request")
			}
			return get(read)
		}
		current, err := state.sampleUsage(ctx)
		cancel()
		if current != nil || err == nil || (commits == 1) != (stage != "before") || (guests == 1) != (stage == "guest") ||
			commits > 1 || guests > 1 || state.writeEpoch != 0 || len(group.writes) != 0 {
			t.Fatalf("cancelled read continued at %s", stage)
		}
	}
}
