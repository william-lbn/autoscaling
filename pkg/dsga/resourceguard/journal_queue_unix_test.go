//go:build linux || darwin

package resourceguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func queueWaitCount(t *testing.T, id journalLockID, want int) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for {
		journalLines.Lock()
		n := 0
		if line := journalLines.lines[id]; line != nil {
			n = line.refs
		}
		journalLines.Unlock()
		if n == want {
			return
		}
		if time.Now().After(deadline) {
			t.Fatalf("queue has %d references, expected %d", n, want)
		}
		time.Sleep(time.Millisecond)
	}
}

func queuedStateDir(t *testing.T) string {
	t.Helper()
	p := t.TempDir()
	if err := os.Chmod(p, 0700); err != nil {
		t.Fatal(err)
	}
	return p
}
func TestJournalQueueHandoffAndExternalLock(t *testing.T) {
	dir := queuedStateDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
	defer cancel()
	first, e := lockState(ctx, dir)
	if e != nil {
		t.Fatal(e)
	}
	defer first.close()
	id := first.turn.id
	// The next owner cannot be a local-only success.
	outside, e := os.OpenFile(filepath.Join(dir, "lock"), os.O_RDWR, 0)
	if e != nil {
		t.Fatal(e)
	}
	defer outside.Close()
	try := func() {
		t.Helper()
		if e := unix.Flock(int(outside.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(e, unix.EWOULDBLOCK) {
			t.Fatalf("external flock: %v", e)
		}
	}
	try()
	waiting, stop := context.WithCancel(ctx)
	defer stop()
	canceled := make(chan error, 1)
	go func() {
		s, e := lockState(waiting, dir)
		if s != nil {
			s.close()
		}
		canceled <- e
	}()
	queueWaitCount(t, id, 2)
	type answer struct {
		s *lockedState
		e error
	}
	next := make(chan answer, 1)
	go func() { s, e := lockState(ctx, dir); next <- answer{s, e} }()
	queueWaitCount(t, id, 3)
	stop()
	if err := <-canceled; !errors.Is(err, context.Canceled) {
		t.Fatalf("canceled: %v", err)
	}
	queueWaitCount(t, id, 2)
	other, e := lockState(ctx, queuedStateDir(t))
	if e != nil {
		t.Fatal(e)
	}
	other.close()
	try()
	first.close()
	a := <-next
	if a.e != nil {
		t.Fatal(a.e)
	}
	defer a.s.close()
	first.close()
	try()
	queueWaitCount(t, id, 1)
	a.s.close()
	queueWaitCount(t, id, 0)
	if err := unix.Flock(int(outside.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
		t.Fatal(err)
	}
	short, done := context.WithTimeout(ctx, 35*time.Millisecond)
	defer done()
	if got, err := lockState(short, dir); got != nil || !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("external owner not honored: %v", err)
	}
	queueWaitCount(t, id, 0)
}
func TestJournalQueueRejectsChangedBinding(t *testing.T) {
	for _, kind := range []string{"directory", "file", "permission"} {
		t.Run(kind, func(t *testing.T) {
			dir := queuedStateDir(t)
			ctx, cancel := context.WithTimeout(context.Background(), 6*time.Second)
			defer cancel()
			held, e := lockState(ctx, dir)
			if e != nil {
				t.Fatal(e)
			}
			defer held.close()
			id := held.turn.id
			result := make(chan error, 1)
			go func() {
				s, e := lockState(ctx, dir)
				if s != nil {
					s.close()
				}
				result <- e
			}()
			queueWaitCount(t, id, 2)
			f := filepath.Join(dir, "lock")
			switch kind {
			case "file":
				if e := os.Rename(f, filepath.Join(dir, "previous")); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(f, nil, 0600); e != nil {
					t.Fatal(e)
				}
			case "directory":
				if e := os.Rename(dir, dir+".old"); e != nil {
					t.Fatal(e)
				}
				if e := os.Mkdir(dir, 0700); e != nil {
					t.Fatal(e)
				}
				if e := os.WriteFile(f, nil, 0600); e != nil {
					t.Fatal(e)
				}
			case "permission":
				if e := os.Chmod(f, 0644); e != nil {
					t.Fatal(e)
				}
			}
			held.close()
			if err := <-result; err == nil || errors.Is(err, context.DeadlineExceeded) {
				t.Fatalf("unexpected stale result: %v", err)
			}
			queueWaitCount(t, id, 0)
		})
	}
}
func TestJournalQueueCancelReleaseRace(t *testing.T) {
	dir := queuedStateDir(t)
	ctx, cancel := context.WithTimeout(context.Background(), 12*time.Second)
	defer cancel()
	for i := 0; i < 48; i++ {
		s, err := lockState(ctx, dir)
		if err != nil {
			t.Fatal(err)
		}
		id := s.turn.id
		q, stop := context.WithCancel(ctx)
		replies := make(chan error, 2)
		go func() {
			v, err := lockState(q, dir)
			if v != nil {
				v.close()
			}
			replies <- err
		}()
		queueWaitCount(t, id, 2)
		go func() {
			v, err := lockState(ctx, dir)
			if v != nil {
				v.close()
			}
			replies <- err
		}()
		queueWaitCount(t, id, 3)
		go stop()
		s.close()
		failures := 0
		for n := 0; n < 2; n++ {
			if err := <-replies; err != nil {
				if !errors.Is(err, context.Canceled) {
					t.Fatal(err)
				}
				failures++
			}
		}
		if failures > 1 {
			t.Fatal("cancellation leaked to successor")
		}
		queueWaitCount(t, id, 0)
	}
}
