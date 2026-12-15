//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"testing"
	"time"
)

type countedCompactKernel struct {
	*fixtureKernel
	onRead func()
	reads  int
}

func (k *countedCompactKernel) ReadBounds(id Identity, l Limits) (Evidence, error) {
	k.reads++
	if k.onRead != nil {
		k.onRead()
	}
	return k.fixtureKernel.ReadBounds(id, l)
}
func TestCompactBeginFreshReadAndDrift(t *testing.T) {
	_, fixture, c := fixtureGuard(t)
	fixture.id.SystemCgroupDevice = fixture.id.CgroupDevice
	fixture.id.SystemCgroupInode = 901
	k := &countedCompactKernel{fixtureKernel: fixture}
	limits := c.limits()
	limits.SystemMemoryMaxBytes = 8 << 20
	k.e = Evidence{MemoryMaxBytes: limits.MemoryMaxBytes, GuestMemTotalBytes: 256 << 20, HugePools: limits.HugePools, WholePoolUpperBytes: 16 << 20, HugeOvercommitDisabled: true, System: &SystemEvidence{Scope: SystemChargedScope, MemoryMaxBytes: 8 << 20, PID1Member: true}}
	r := record{Identity: k.id, Floor: 1}
	begin := r
	verify := func(pass bool) {
		t.Helper()
		count := k.reads
		_, err := readCompactRoleBounds(k, &r, &begin, limits)
		if (err == nil) != pass || k.reads != count+1 {
			t.Fatalf("pass=%t err=%v reads=%d", pass, err, k.reads-count)
		}
	}
	verify(true)
	k.e.CgroupPopulated = true
	verify(false)
	k.e.CgroupPopulated = false
	k.e.System.PID1Member = false
	verify(false)
	k.e.System.PID1Member = true
	k.e.MemoryMaxBytes++
	verify(false)
	k.e.MemoryMaxBytes--
	k.id.CgroupInode++
	verify(false)
	k.id.CgroupInode--
	verify(true)
	r.Floor++
	if _, err := readCompactRoleBounds(k, &r, &begin, limits); err == nil || k.reads != 6 {
		t.Fatal("journal drift accepted or deferred")
	}
}
func TestCompactBeginTopologyDriftAfterBounds(t *testing.T) {
	_, _, c := fixtureGuard(t)
	l := c.limits()
	l.PidsMaxTasks = 128
	for _, test := range []struct {
		name   string
		change func(*NormalSplitTopologySnapshot)
	}{
		{"identity", func(s *NormalSplitTopologySnapshot) { s.Identity.CgroupInode++ }},
		{"memory", func(s *NormalSplitTopologySnapshot) { s.Parent.MemoryMaxBytes++ }},
		{"usage", func(s *NormalSplitTopologySnapshot) { s.Parent.MemoryCurrentBytes = s.Parent.MemoryMaxBytes + 1 }},
		{"swap", func(s *NormalSplitTopologySnapshot) { s.Parent.SwapCurrentBytes = 1 }},
		{"pids", func(s *NormalSplitTopologySnapshot) { s.Parent.PidsMaxTasks-- }},
		{"parent", func(s *NormalSplitTopologySnapshot) { s.Parent.Empty = false }},
		{"private", func(s *NormalSplitTopologySnapshot) { s.Private.Empty = false }},
		{"arrays", func(s *NormalSplitTopologySnapshot) { s.Arrays.Empty = false }},
		{"missing", func(s *NormalSplitTopologySnapshot) { s.Arrays = nil }},
	} {
		t.Run(test.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(context.Background())
			defer cancel()
			s := NormalSplitTopologySnapshot{Identity: c.Identity, Parent: normalSplitNode{Empty: true, MemoryMaxBytes: l.MemoryMaxBytes, PidsMaxTasks: l.PidsMaxTasks}, Private: &normalSplitNode{Empty: true}, Arrays: &normalSplitNode{Empty: true}}
			if err := compactBeginFinal(ctx, s, c.Identity, l); err != nil {
				t.Fatal(err)
			}
			test.change(&s)
			if !errors.Is(compactBeginFinal(ctx, s, c.Identity, l), ErrUnknown) {
				t.Fatal("accepted drift")
			}
			cancel()
			if !errors.Is(compactBeginFinal(ctx, s, c.Identity, l), context.Canceled) {
				t.Fatal("caller cancellation ignored")
			}
		})
	}
}
func TestCompactBeginKeepsOriginalLock(t *testing.T) {
	g, fixture, c := fixtureGuard(t)
	acquired := false
	confirmHeld := func() {
		ctx, cancel := context.WithTimeout(context.Background(), 25*time.Millisecond)
		defer cancel()
		second, err := lockState(ctx, g.config.StateDir)
		if second != nil {
			second.close()
			t.Fatal("lock released early")
		}
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatal(err)
		}
	}
	err := g.withRecordObserved(context.Background(), func() { confirmHeld(); acquired = true }, func(r *record, s *lockedState) error {
		if !acquired {
			t.Fatal("validation preceded lock")
		}
		k := &countedCompactKernel{fixtureKernel: fixture, onRead: confirmHeld}
		begin := *r
		// This fixture lacks live system placement. Verify lock coverage even on failure.
		_, _ = readCompactRoleBounds(k, r, &begin, c.limits())
		if k.reads != 1 {
			t.Fatal("bounds not read")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()
	again, err := lockState(ctx, g.config.StateDir)
	if err != nil {
		t.Fatal(err)
	}
	again.close()
}
