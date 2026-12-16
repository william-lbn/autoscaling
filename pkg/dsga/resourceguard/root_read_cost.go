package resourceguard

import (
	"context"
	"os"
	"sync/atomic"
	"time"

	"k8s.io/klog/v2"
)

type rootReadCostKey struct{}

// Diagnostic only. Zero means the lock is outside an instrumented HTTP
// read. Join within the same Guest boot and process, never across restarts.
var nextRootRead atomic.Uint64

type journalRoleKey struct{}

type rootReadCost struct {
	readID                                      uint64
	runtimeInput, facts, topology, bounds, huge time.Duration
	start                                       time.Time
	base, idle                                  time.Duration
	locks, lockNS                               atomic.Int64
}

func startRootRead(ctx context.Context) (context.Context, *rootReadCost) {
	c := &rootReadCost{start: time.Now(), readID: nextRootRead.Add(1)}
	return context.WithValue(ctx, rootReadCostKey{}, c), c
}
func (c *rootReadCost) addLock(start time.Time) {
	c.locks.Add(1)
	c.lockNS.Add(int64(time.Since(start)))
}
func (c *rootReadCost) report(operation string) {
	elapsed := time.Since(c.start)
	if elapsed < time.Second {
		return
	}
	// Flock acquisition includes retries, excludes opening the file and
	// holding the lock, and overlaps the stage totals.
	klog.InfoS("DSGA Root slow read", "guard_pid", os.Getpid(), "read_id", c.readID, "operation", operation, "elapsed_ms", elapsed.Milliseconds(),
		"base_ms", c.base.Milliseconds(), "idle_ms", c.idle.Milliseconds(),
		"remaining_ms", (elapsed - c.base - c.idle).Milliseconds(),
		"runtime_ms", c.runtimeInput.Milliseconds(), "facts_ms", c.facts.Milliseconds(), "topology_ms", c.topology.Milliseconds(), "bounds_ms", c.bounds.Milliseconds(), "huge_ms", c.huge.Milliseconds(),
		"lock_calls", c.locks.Load(), "lock_acquire_ms", time.Duration(c.lockNS.Load()).Milliseconds())
}
