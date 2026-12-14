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
