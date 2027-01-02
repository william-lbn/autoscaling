//go:build linux

package main

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"os"
	"strconv"
	"sync/atomic"

	"github.com/neondatabase/autoscaling/pkg/api"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"golang.org/x/sys/unix"
)

// taskTicks keeps kernel units. guest_time is already included in utime.
// Do not assume any particular USER_HZ or count child processes twice.
type taskTicks struct{ user, system, guest uint64 }

func processTicks(data []byte, pid uint32, birth uint64) (taskTicks, bool) {
	var zero taskTicks
	open, closeParen := bytes.IndexByte(data, '('), bytes.LastIndexByte(data, ')')
	if pid == 0 || birth == 0 || open < 2 || closeParen <= open || data[open-1] != ' ' || closeParen+1 >= len(data) || data[closeParen+1] != ' ' {
		return zero, false
	}
	actual, err := strconv.ParseUint(string(data[:open-1]), 10, 32)
	if err != nil || uint32(actual) != pid {
		return zero, false
	}
	// The command in parentheses may itself contain spaces, newlines and ')'.
	fields := bytes.Fields(data[closeParen+1:])
	if len(fields) < 43-2 || len(fields[0]) != 1 || bytes.ContainsAny(fields[0], "ZXx") {
		return zero, false
	}
	var result taskTicks
	var ticks uint64
	for _, field := range []struct {
		number int
		out    *uint64
	}{
		{14, &result.user}, {15, &result.system}, {22, &ticks}, {43, &result.guest},
	} {
		*field.out, err = strconv.ParseUint(string(fields[field.number-3]), 10, 64)
		if err != nil {
			return zero, false
		}
	}
	if ticks != birth || result.guest > result.user {
		return zero, false
	}
	return result, true
}

type costPoint struct {
	receipt                              runnercpu.Observation
	epoch, start, end, groupUS, runnerUS uint64
	task                                 taskTicks
}

func readCost(epoch uint64, current *api.VCPUCgroup) (costPoint, bool) {
	var zero costPoint
	if current == nil || current.Managed == nil || current.Usage.UsageUS == nil {
		return zero, false
	}
	o := current.Managed
	f, err := os.Open("/proc/" + strconv.FormatUint(uint64(o.QEMUPID), 10) + "/stat")
	if err != nil {
		return zero, false
	}
	defer f.Close()
	const limit = 8192
	data, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || len(data) > limit {
		return zero, false
	}
	ticks, ok := processTicks(data, o.QEMUPID, o.QEMUStartTicks)
	var ru unix.Rusage
	if !ok || unix.Getrusage(unix.RUSAGE_SELF, &ru) != nil {
		return zero, false
	}
	end, err := cpuObservationBootTime()
	user, sys := ru.Utime.Nano(), ru.Stime.Nano()
	if err != nil || user < 0 || sys < 0 || end < o.ObservedBootTimeNS {
		return zero, false
	}
	return costPoint{receipt: *o, epoch: epoch, start: current.Usage.StartedBootTimeNS, end: end, groupUS: *current.Usage.UsageUS,
		runnerUS: uint64(user)/1000 + uint64(sys)/1000, task: ticks}, true
}

type costDelta struct {
	groupUS, runnerUS, hostUser, system, guest uint64
}

func (a costPoint) until(b costPoint) (costDelta, bool) {
	var zero costDelta
	if a.start == 0 || a.start > a.receipt.ObservedBootTimeNS || a.receipt.ObservedBootTimeNS > a.end ||
		b.start <= a.end || b.start > b.receipt.ObservedBootTimeNS || b.receipt.ObservedBootTimeNS > b.end ||
		a.epoch != b.epoch || a.receipt.Pending || b.receipt.Pending || !sameCPUInterval(&a.receipt, &b.receipt) ||
		a.groupUS > b.groupUS || a.runnerUS > b.runnerUS || a.task.user > b.task.user || a.task.system > b.task.system || a.task.guest > b.task.guest {
		return zero, false
	}
	user, guest := b.task.user-a.task.user, b.task.guest-a.task.guest
	if guest > user {
		return zero, false
	}
	return costDelta{b.groupUS - a.groupUS, b.runnerUS - a.runnerUS, user - guest, b.task.system - a.task.system, guest}, true
}

// Only successful owner-initiated reads enter the pair. No new polling,
// Guest calls, or control decisions. An unavailable stderr drops diagnostics
// instead of blocking the CPU controller. No identifiers or paths are logged.
func (s *managedCPU) costObserver() func(context.Context, cpuSampleStart, *api.VCPUCgroup) {
	var previous costPoint
	var busy atomic.Bool
	return func(ctx context.Context, start cpuSampleStart, current *api.VCPUCgroup) {
		a := previous
		previous = costPoint{}
		if ctx.Err() != nil || current == nil {
			return
		}
		b, ok := readCost(start.epoch, current)
		if !ok || !s.stillCurrent(ctx, start) {
			return
		}
		previous = b
		d, ok := a.until(b)
		if !ok || !busy.CompareAndSwap(false, true) {
			return
		}
		go func() {
			defer busy.Store(false)
			fmt.Fprintf(os.Stderr, "dsga_cpu_cost generation=%d milli=%d previous_ns=%d observed_ns=%d min_ns=%d max_ns=%d group_us=%d runner_us=%d qemu_user_ticks=%d qemu_sys_ticks=%d guest_ticks=%d\n",
				b.receipt.Generation, b.receipt.TargetMillicores, a.receipt.ObservedBootTimeNS, b.receipt.ObservedBootTimeNS,
				b.start-a.end, b.end-a.start, d.groupUS, d.runnerUS, d.hostUser, d.system, d.guest)
		}()
	}
}
