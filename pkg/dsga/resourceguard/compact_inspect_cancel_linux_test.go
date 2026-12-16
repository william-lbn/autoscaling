//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"reflect"
	"testing"
	"time"
)

// Return real fixture evidence and signal cancellation inside the last read.
// No scheduler timing or additional goroutine is involved.
type cancelObservationKernel struct {
	*fixtureKernel
	atRead context.CancelFunc
	fail   error
	reads  int
}

func (k *cancelObservationKernel) readBoundsInterruptible(id Identity, l Limits, gate *compactBeginGate) (Evidence, error) {
	k.reads++
	if gate == nil || gate.shouldYield() {
		return Evidence{}, errors.New("unexpected sampling path")
	}
	e, err := k.fixtureKernel.ReadBounds(id, l)
	if err != nil {
		return Evidence{}, err
	}
	if k.atRead != nil {
		k.atRead()
	}
	return e, k.fail
}

func TestCompactInspectStateCancelAtRead(t *testing.T) {
	for _, mode := range []string{"success", "cancel_at_read", "kernel_error_and_cancel"} {
		t.Run(mode, func(t *testing.T) {
			root, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			g, fixture, b, _ := freshBootstrapFixture(t)
			if _, err := g.Bootstrap(root, b); err != nil {
				t.Fatal(err)
			}
			writes := fixture.writes
			original, err := g.InspectState(root)
			if err != nil {
				t.Fatal(err)
			}
			if _, err := original.ConfirmedLimits(); err != nil {
				t.Fatal(err)
			}
			ctx, cancel := context.WithCancel(root)
			defer cancel()
			k := &cancelObservationKernel{fixtureKernel: fixture}
			if mode != "success" {
				k.atRead = cancel
			}
			if mode == "kernel_error_and_cancel" {
				k.fail = errors.New("test bounds read failed")
			}
			g.kernel = k
			got, err := g.InspectState(ctx)
			if k.reads != 1 || root.Err() != nil || g.compactBegins.pending() != nil {
				t.Fatal("unexpected sampling or gate state", k.reads, root.Err())
			}
			if mode == "success" {
				if err != nil || ctx.Err() != nil || !reflect.DeepEqual(got, original) {
					t.Fatal("normal snapshot changed", err)
				}
			} else {
				if !errors.Is(ctx.Err(), context.Canceled) || !reflect.DeepEqual(got, View{}) {
					t.Fatal("published canceled read", err)
				}
				if k.fail == nil {
					if !errors.Is(err, context.Canceled) {
						t.Fatal("lost cancellation", err)
					}
				} else {
					var observation *stateObservationError
					if !errors.Is(err, k.fail) || !errors.As(err, &observation) {
						t.Fatal("masked original sampling failure", err)
					}
				}
			}
			// Reuse the original identity and ledger with a fresh context.
			k.atRead, k.fail = nil, nil
			next, err := g.InspectState(root)
			if err != nil || k.reads != 2 || !reflect.DeepEqual(next, original) || fixture.writes != writes {
				t.Fatal("read changed the next observation or mutated kernel", err)
			}
		})
	}
}

// Cancel at the identity boundary. The ordinary record must still validate,
// the expensive bounds read must not start, and the next reader must get a
// fresh observation from the original lock and ledger.
type cancelAfterIdentityKernel struct {
	*cancelObservationKernel
	stop context.CancelFunc
	fail error
}

func (k *cancelAfterIdentityKernel) Identity() (Identity, error) {
	id, err := k.fixtureKernel.Identity()
	k.stop()
	if err != nil {
		return id, err
	}
	return id, k.fail
}

func TestJournalWindowCancellationBeforeBounds(t *testing.T) {
	for _, mode := range []string{"cancel", "identity_failure"} {
		t.Run(mode, func(t *testing.T) {
			root, done := context.WithTimeout(context.Background(), 10*time.Second)
			defer done()
			g, k, b, _ := freshBootstrapFixture(t)
			if _, e := g.Bootstrap(root, b); e != nil {
				t.Fatal(e)
			}
			old, e := g.InspectState(root)
			if e != nil {
				t.Fatal(e)
			}
			writes := k.writes
			ctx, cancel := context.WithCancel(root)
			defer cancel()
			sampler := &cancelObservationKernel{fixtureKernel: k}
			driver := &cancelAfterIdentityKernel{cancelObservationKernel: sampler, stop: cancel}
			want := context.Canceled
			if mode == "identity_failure" {
				driver.fail = errors.New("identity observation unavailable")
				want = driver.fail
			}
			g.kernel = driver
			got, err := g.InspectState(ctx)
			if !errors.Is(err, want) || !reflect.DeepEqual(got, View{}) || sampler.reads != 0 {
				t.Fatalf("read after cancellation or masked failure: %v, reads=%d", err, sampler.reads)
			}
			g.kernel = sampler
			next, err := g.InspectState(root)
			if err != nil || !reflect.DeepEqual(next, old) || sampler.reads != 1 || k.writes != writes {
				t.Fatalf("subsequent sample changed: %v", err)
			}
		})
	}
}

func TestJournalWindowReadCorrelation(t *testing.T) {
	root, stop := context.WithTimeout(context.Background(), 10*time.Second)
	defer stop()
	dir := queuedStateDir(t)
	ctx, a := startRootRead(root)
	_, b := startRootRead(root)
	if a.readID == 0 || b.readID == 0 || a.readID == b.readID {
		t.Fatal("read identity collision")
	}
	for i := int64(1); i <= 2; i++ {
		s, err := lockState(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		turn := s.turn
		s.close()
		if turn == nil || turn.readID != a.readID || turn.role != "" || turn.attempts != 1 || turn.contentions != 0 || turn.interruptions != 0 || turn.outcome != "acquired" || a.locks.Load() != i {
			t.Fatal("lost lock acquisition or wrong correlation")
		}
	}
	if b.locks.Load() != 0 {
		t.Fatal("cross-read attribution")
	}
	other, err := lockState(root, dir)
	if err != nil {
		t.Fatal(err)
	}
	other.close()
	if other.turn.readID != 0 || other.turn.role != "" {
		t.Fatal("unrelated lock got a request ID")
	}
}

func TestJournalWindowFixedServiceScope(t *testing.T) {
	for _, role := range []string{"logs", "clock", "network", "daemon", "udev", "udev-init", "kernel-version", "acpi"} {
		ctx := systemCheckContext(context.Background(), role)
		if actual, _ := ctx.Value(journalRoleKey{}).(string); actual != role {
			t.Fatal("lost fixed service role")
		}
	}
	for _, other := range []string{"", "user_input", "daemon-other", "daemon\nvalue"} {
		if ctx := systemCheckContext(context.Background(), other); ctx.Value(journalRoleKey{}) != nil {
			t.Fatal("unvalidated diagnostic label")
		}
	}
}
