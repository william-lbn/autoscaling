package resourceguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// 真 StateDir/flock，物理内核用 U 模型。GET 的基础读取与资格必须独立；
// 后两次观察只共享锁，不共享已解码记录、动态事实或上次资格。
func TestRootReadPhysicalQualificationOneLock(t *testing.T) {
	g, k, in := originFixture(t)
	base, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := g.physicalOrigin(base, in, physicalOriginCapture); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Bootstrap(base, in.bootstrap); err != nil {
		t.Fatal(err)
	}
	for i := 0; i < 2; i++ {
		ctx, cost := startRootRead(base)
		if _, err := g.InspectState(ctx); err != nil {
			t.Fatal(err)
		}
		l := qualificationReadLock{guard: g}
		if _, err := l.observeInputs(ctx, in); err != nil {
			t.Fatal(err)
		}
		if err := l.withRecord(ctx, func(r *record, s *lockedState) error {
			if s != l.state || r.Identity != in.bootstrap.Identity {
				t.Fatal("not attached to original record")
			}
			return nil
		}); err != nil {
			t.Fatal(err)
		}
		if cost.locks.Load() != 2 {
			t.Fatal("base and physical/qualification should take two locks", cost.locks.Load())
		}
		if _, err := g.physicalOriginUsing(ctx, in, physicalOriginReplay, l.state); err == nil {
			t.Fatal("borrowed lock permitted replay")
		}
		stop, done := context.WithCancel(ctx)
		done()
		if e := l.withRecord(stop, func(*record, *lockedState) error { t.Fatal("cancelled callback"); return nil }); !errors.Is(e, context.Canceled) {
			t.Fatal(e)
		}
		l.close()
		if l.state != nil {
			t.Fatal("retained prior lock")
		}
	}
	// 模拟下一次 GET 的物理来源漂移，不得误用上一次成功结果。
	k.first.Identity.VMUID = "changed"
	l := qualificationReadLock{guard: g}
	defer l.close()
	if _, err := l.observeInputs(base, in); err == nil {
		t.Fatal("stale physical observation")
	}
}

func TestRootReadQualificationReloadsJournal(t *testing.T) {
	g, _, in := originFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := g.physicalOrigin(ctx, in, physicalOriginCapture); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Bootstrap(ctx, in.bootstrap); err != nil {
		t.Fatal(err)
	}
	l := qualificationReadLock{guard: g}
	defer l.close()
	if _, err := l.observeInputs(ctx, in); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(g.config.StateDir, "state.json"), []byte("{"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := l.withRecord(ctx, func(*record, *lockedState) error { t.Fatal("accepted stale journal"); return nil }); err == nil {
		t.Fatal("changed record accepted")
	}
}

func TestRootReadQualificationRejectsReplacedLock(t *testing.T) {
	g, _, in := originFixture(t)
	ctx, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	if _, err := g.physicalOrigin(ctx, in, physicalOriginCapture); err != nil {
		t.Fatal(err)
	}
	if _, err := g.Bootstrap(ctx, in.bootstrap); err != nil {
		t.Fatal(err)
	}
	l := qualificationReadLock{guard: g}
	defer l.close()
	if _, err := l.observeInputs(ctx, in); err != nil {
		t.Fatal(err)
	}
	p := filepath.Join(g.config.StateDir, "lock")
	if err := os.Rename(p, p+".prior"); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(p, nil, 0600); err != nil {
		t.Fatal(err)
	}
	if err := l.withRecord(ctx, func(*record, *lockedState) error { t.Fatal("accepted replaced lock"); return nil }); !errors.Is(err, ErrUnknown) {
		t.Fatal(err)
	}
}
