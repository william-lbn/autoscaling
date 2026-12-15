//go:build linux && amd64

package resourceguard

import (
	"context"
	"testing"
	"time"
)

// Both observed acquisition and qualification with an already held lock must
// sample identity again. The fixture only mutates in this synchronous call.
func TestCompactObservedQualificationRechecksIdentity(t *testing.T) {
	g, k, b, _ := freshBootstrapFixture(t)
	root, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := g.Bootstrap(root, b); err != nil {
		t.Fatal(err)
	}
	ctx, cost := startRootRead(root)
	writes := k.writes
	acquired := 0
	drift := func() {
		k.mu.Lock()
		k.id.VMUID = "different-vm"
		k.mu.Unlock()
	}
	unreachable := func(*record, *lockedState) error {
		t.Fatal("foreign identity reached record consumer")
		return nil
	}
	err := g.withRecordObserved(ctx, func() {
		acquired++
		if cost.locks.Load() != 1 {
			t.Fatal("hook ran before lock acquisition")
		}
		drift()
	}, unreachable)
	if err == nil || acquired != 1 {
		t.Fatal("observed acquisition accepted drift or skipped hook", err, acquired)
	}

	k.mu.Lock()
	k.id = b.Identity
	k.mu.Unlock()
	err = g.withRecordObserved(ctx, func() { acquired++ }, func(r *record, state *lockedState) error {
		// Borrow the state only during the owning callback.
		l := qualificationReadLock{guard: g, state: state}
		if err := l.withRecord(ctx, func(next *record, held *lockedState) error {
			if held != state || next == r || next.Identity != b.Identity {
				t.Fatal("qualification failed to reload on original lock")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		drift()
		if err := l.withRecord(ctx, unreachable); err == nil || ctx.Err() != nil {
			t.Fatal("borrowed lock failed to reject identity drift", err, ctx.Err())
		}
		return nil
	})
	if err != nil || acquired != 2 || cost.locks.Load() != 2 || k.writes != writes {
		t.Fatal("unexpected observation side effects", err, acquired, cost.locks.Load(), k.writes)
	}
}
