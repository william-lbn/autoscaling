//go:build linux

package resourceguard

import (
	"context"
	"fmt"
	"os"
	"time"
)

type nativeRPCTiming struct {
	driverMS, moveStartMS, moveDoneMS, finalMS                   int64
	action                                                       string
	start, deadline                                              time.Time
	stage                                                        uint32
	acquiredMS, validatedMS, sourceMS, traceStartMS, traceDoneMS int64
}

func newNativeRPCTiming(ctx context.Context, action string) *nativeRPCTiming {
	deadline, _ := ctx.Deadline()
	return &nativeRPCTiming{driverMS: -1, moveStartMS: -1, moveDoneMS: -1, finalMS: -1, action: action, start: time.Now(), deadline: deadline, acquiredMS: -1, validatedMS: -1, sourceMS: -1, traceStartMS: -1, traceDoneMS: -1}
}
func (t *nativeRPCTiming) elapsed() int64 { return time.Since(t.start).Milliseconds() }
func (t *nativeRPCTiming) acquired()      { t.acquiredMS = t.elapsed() }
func (t *nativeRPCTiming) validated()     { t.validatedMS = t.elapsed() }

// Emit only after unlocking, never including peer IDs or packet data.
func (t *nativeRPCTiming) report() {
	if time.Since(t.start) < time.Second {
		return
	}
	fmt.Fprintf(os.Stderr, "DSGA_RPC_TIMING action=%s stage=%d lock_budget_ms=%d acquired_ms=%d validated_ms=%d source_ms=%d trace_start_ms=%d driver_ms=%d move_start_ms=%d move_done_ms=%d final_ms=%d trace_done_ms=%d total_ms=%d remaining_ms=%d\n", t.action, t.stage, t.deadline.Sub(t.start).Milliseconds(), t.acquiredMS, t.validatedMS, t.sourceMS, t.traceStartMS, t.driverMS, t.moveStartMS, t.moveDoneMS, t.finalMS, t.traceDoneMS, t.elapsed(), time.Until(t.deadline).Milliseconds())
}
