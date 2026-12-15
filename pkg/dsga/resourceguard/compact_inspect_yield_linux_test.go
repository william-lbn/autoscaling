//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sync"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// 测试仅替换内核采样，InspectState、原目录文件锁、读账、校验及 FenceBound 都走真实实现。
// 只有首次采样已经返回让行错误后，才把 Done 的求值当作等待点。取消信号本身保持原样。
type inspectYieldContext struct {
	context.Context
	yielded chan struct{}
	waiting chan struct{}
	once    sync.Once
}

func (c *inspectYieldContext) Done() <-chan struct{} {
	select {
	case <-c.yielded:
		c.once.Do(func() { close(c.waiting) })
	default:
	}
	return c.Context.Done()
}

type inspectYieldKernel struct {
	*fixtureKernel
	gate                *compactBeginGate
	probe               *os.File
	yielded             chan struct{}
	identities, samples int
}

func (k *inspectYieldKernel) Identity() (Identity, error) {
	k.identities++
	return k.fixtureKernel.Identity()
}

func (k *inspectYieldKernel) readBoundsInterruptible(id Identity, limits Limits, gate *compactBeginGate) (Evidence, error) {
	k.samples++
	if gate != k.gate || gate.shouldYield() || k.identities != k.samples {
		return Evidence{}, fmt.Errorf("unexpected gate or stale identity at sample %d", k.samples)
	}
	// 独立打开的描述符在每次实际采样时都不能取得同一把排他锁。
	if err := unix.Flock(int(k.probe.Fd()), unix.LOCK_EX|unix.LOCK_NB); !errors.Is(err, unix.EWOULDBLOCK) {
		if err == nil {
			_ = unix.Flock(int(k.probe.Fd()), unix.LOCK_UN)
		}
		return Evidence{}, fmt.Errorf("sample %d outside original flock: %v", k.samples, err)
	}
	e, err := k.fixtureKernel.ReadBounds(id, limits)
	if err != nil || k.samples != 1 {
		return e, err
	}
	// 首份返回有完整数值，误用旧结果仍然能通过 View.Validate，必须另外比对新观测。
	gate.enter()
	close(k.yielded)
	return e, &kernelBoundsSourceError{step: "cgroup_task_activity", err: errCompactBeginPending}
}

func TestCompactInspectStateYield(t *testing.T) {
	for _, mode := range []string{"fresh", "cancel", "identity_drift"} {
		t.Run(mode, func(t *testing.T) {
			g, fixture, b, _ := freshBootstrapFixture(t)
			// 仅防止故障用例挂死。成功条件没有 sleep 或依赖时间差的断言。
			watchdog, stop := context.WithTimeout(context.Background(), 10*time.Second)
			defer stop()
			if _, err := g.Bootstrap(watchdog, b); err != nil {
				t.Fatal(err)
			}
			old, err := fixture.ReadBounds(b.Identity, b.Limits)
			if err != nil {
				t.Fatal(err)
			}
			writes := fixture.writes
			probe, err := os.OpenFile(filepath.Join(g.config.StateDir, "lock"), os.O_RDWR, 0)
			if err != nil {
				t.Fatal(err)
			}
			defer probe.Close()
			caller, cancel := context.WithCancel(watchdog)
			ctx := &inspectYieldContext{Context: caller, yielded: make(chan struct{}), waiting: make(chan struct{})}
			k := &inspectYieldKernel{fixtureKernel: fixture, gate: &g.compactBegins, probe: probe, yielded: ctx.yielded}
			g.kernel = k
			type result struct {
				v   View
				err error
			}
			out := make(chan result, 1)
			stopped := make(chan struct{})
			go func() {
				defer close(stopped)
				v, e := g.InspectState(ctx)
				out <- result{v, e}
			}()
			defer func() {
				cancel()
				select {
				case <-stopped:
					if g.compactBegins.pending() != nil {
						g.compactBegins.leave()
					}
				case <-watchdog.Done():
					t.Error("reader did not terminate")
				}
			}()
			select {
			case <-ctx.waiting:
			case got := <-out:
				t.Fatalf("InspectState exited before waiting for Begin: %v", got.err)
			case <-watchdog.Done():
				t.Fatal("reader did not reach Begin wait")
			}
			if g.compactBegins.pending() == nil {
				t.Fatal("Begin disappeared before handoff")
			}
			// 同一 inode 此时必须可上锁。只在让行时推进测试目录的持久层水位。
			if err := unix.Flock(int(probe.Fd()), unix.LOCK_EX|unix.LOCK_NB); err != nil {
				t.Fatalf("flock retained across yield: %v", err)
			}
			if err := unix.Flock(int(probe.Fd()), unix.LOCK_UN); err != nil {
				t.Fatal(err)
			}
			if mode == "cancel" {
				cancel() // 门保持关闭，直到读者返回。不能借由解除门控触发取消。
			} else {
				writer := &Guard{config: g.config, kernel: fixture}
				if id, e := writer.FenceBound(watchdog, b.Identity, b.IssuerEpoch+1); e != nil || id != b.Identity {
					t.Fatalf("original writer could not advance floor: %v", e)
				}
				fixture.mu.Lock()
				fixture.e.MemoryCurrentBytes = old.MemoryCurrentBytes + 4096
				if mode == "identity_drift" {
					fixture.id.CgroupInode++
				}
				fixture.mu.Unlock()
				g.compactBegins.leave()
			}
			var got result
			select {
			case got = <-out:
			case <-watchdog.Done():
				t.Fatal("InspectState did not finish")
			}
			if fixture.writes != writes {
				t.Fatal("inspection mutated kernel")
			}
			if mode == "fresh" {
				if got.err != nil || k.identities != 2 || k.samples != 2 || got.v.IssuerFloorEpoch != b.IssuerEpoch+1 || got.v.Identity != b.Identity {
					t.Fatalf("stale journal or missing retry: err=%v identities=%d samples=%d floor=%d", got.err, k.identities, k.samples, got.v.IssuerFloorEpoch)
				}
				expected := old
				expected.MemoryCurrentBytes += 4096
				if !reflect.DeepEqual(got.v.Actual, expected) {
					t.Fatal("returned stale or mixed evidence")
				}
				if _, err := got.v.ConfirmedLimits(); err != nil {
					t.Fatal(err)
				}
				return
			}
			if !reflect.DeepEqual(got.v, View{}) || got.err == nil || k.samples != 1 {
				t.Fatal("published evidence despite cancellation or drift")
			}
			if mode == "cancel" {
				if !errors.Is(got.err, context.Canceled) || k.identities != 1 || g.compactBegins.pending() == nil {
					t.Fatal("cancellation bypassed gate", got.err)
				}
			} else if k.identities != 2 || got.err.Error() != "resource journal identity changed; controlled recovery required" {
				t.Fatal("changed identity did not fail at journal validation", got.err)
			}
		})
	}
}
