//go:build linux

package resourceguard

import (
	"context"
	"fmt"
	"golang.org/x/sys/unix"
	"os"
	"time"
)

// Process CPU includes other Guard goroutines. It excludes the Guest's
// child processes, so it cannot be used as an entitlement or deadline.
func nativeGuardCPU() int64 {
	var t unix.Timespec
	if unix.ClockGettime(unix.CLOCK_PROCESS_CPUTIME_ID, &t) != nil {
		return -1
	}
	return t.Nano()
}
func nativeCPUInterval(start, end int64) int64 {
	if start < 0 || end < start {
		return -1
	}
	return (end - start) / 1000
}

type nativeRPCTiming struct {
	startupPriority                                              bool
	queueMS, flockMS                                             int64
	layoutReads, layoutHits, layoutMicros                        int64
	arrayOp                                                      uint32
	cpuStart, cpuAtLock                                          int64
	driverMS, moveStartMS, moveDoneMS, finalMS                   int64
	action                                                       string
	start, deadline                                              time.Time
	stage                                                        uint32
	acquiredMS, validatedMS, sourceMS, traceStartMS, traceDoneMS int64
}

func newNativeRPCTiming(ctx context.Context, action string) *nativeRPCTiming {
	deadline, _ := ctx.Deadline()
	return &nativeRPCTiming{queueMS: -1, flockMS: -1, layoutReads: layoutReads.Load(), layoutHits: layoutHits.Load(), layoutMicros: layoutMicros.Load(), cpuStart: nativeGuardCPU(), cpuAtLock: -1, driverMS: -1, moveStartMS: -1, moveDoneMS: -1, finalMS: -1, action: action, start: time.Now(), deadline: deadline, acquiredMS: -1, validatedMS: -1, sourceMS: -1, traceStartMS: -1, traceDoneMS: -1}
}
func (t *nativeRPCTiming) elapsed() int64 { return time.Since(t.start).Milliseconds() }
func (t *nativeRPCTiming) acquired()      { t.acquiredMS = t.elapsed(); t.cpuAtLock = nativeGuardCPU() }
func (t *nativeRPCTiming) validated()     { t.validatedMS = t.elapsed() }

// acquiredMS also includes caller validation and scheduling. Capture the
// actual admission and flock intervals from this request, never a nearby log.
func (t *nativeRPCTiming) recordLock(turn *journalTurn) {
	if turn == nil || turn.start.IsZero() || turn.head.Before(turn.start) || turn.locked.Before(turn.head) {
		return
	}
	t.queueMS = turn.head.Sub(turn.start).Milliseconds()
	t.flockMS = turn.locked.Sub(turn.head).Milliseconds()
}

// Emit only after unlocking, never including peer IDs or packet data.
func (t *nativeRPCTiming) report() {
	if time.Since(t.start) < time.Second {
		return
	}
	fmt.Fprintf(os.Stderr, "DSGA_RPC_TIMING action=%s stage=%d lock_budget_ms=%d acquired_ms=%d validated_ms=%d source_ms=%d trace_start_ms=%d driver_ms=%d move_start_ms=%d move_done_ms=%d final_ms=%d trace_done_ms=%d total_ms=%d remaining_ms=%d array_op=%d guard_cpu_to_lock_us=%d guard_cpu_total_us=%d process_layout_reads=%d process_layout_hits=%d process_layout_us=%d queue_ms=%d flock_ms=%d startup_priority=%t\n", t.action, t.stage, t.deadline.Sub(t.start).Milliseconds(), t.acquiredMS, t.validatedMS, t.sourceMS, t.traceStartMS, t.driverMS, t.moveStartMS, t.moveDoneMS, t.finalMS, t.traceDoneMS, t.elapsed(), time.Until(t.deadline).Milliseconds(), t.arrayOp, nativeCPUInterval(t.cpuStart, t.cpuAtLock), nativeCPUInterval(t.cpuStart, nativeGuardCPU()), layoutReads.Load()-t.layoutReads, layoutHits.Load()-t.layoutHits, layoutMicros.Load()-t.layoutMicros, t.queueMS, t.flockMS, t.startupPriority)
}
