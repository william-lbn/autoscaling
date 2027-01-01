//go:build linux

package main

import (
	"context"
	"fmt"
	"os"
	"time"

	"github.com/neondatabase/autoscaling/pkg/api"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
)

// Local diagnostics only. These intervals describe the entire cgroup during
// and between publications, not the CPU consumed by the publishing goroutine.
// They cannot be submitted to the sampler or authorize a capacity change.
type pollCounter struct {
	at         time.Time
	epoch      uint64
	generation int64
	milli      uint32
	usage      uint64
	stats      runnercpu.Statistics
}

func (s *managedCPU) pollCounter(ctx context.Context) (pollCounter, bool) {
	if s == nil {
		return pollCounter{}, false
	}
	src, ok := s.beginSample(ctx)
	if !ok || src.source.kernel == nil {
		return pollCounter{}, false
	}
	k, i := src.source.kernel, src.source.intent
	dev, ino, err := k.identity()
	if err != nil || dev != i.CgroupDevice || ino != i.CgroupInode || i.TargetMillicores == 0 {
		return pollCounter{}, false
	}
	raw, err := k.read("cpu.max")
	if err != nil {
		return pollCounter{}, false
	}
	quota, period, err := parseCPUQuota(raw)
	if err != nil || period != runnercpu.PeriodUS || quota != uint64(i.TargetMillicores)*period/1000 {
		return pollCounter{}, false
	}
	// read() verifies the original cgroup and both processes. No Guest,
	// commitment service, API, SQL or other workload is queried here.
	stat, err := k.read("cpu.stat")
	if err != nil {
		return pollCounter{}, false
	}
	at := time.Now()
	pressure, err := k.read("cpu.pressure")
	if err != nil {
		return pollCounter{}, false
	}
	var usage api.CPUUsage
	st, err := parseCPUStatisticsWithUsage(stat, pressure, &usage)
	if err != nil || usage.UsageUS == nil || !s.stillCurrent(ctx, src) {
		return pollCounter{}, false
	}
	return pollCounter{at, src.epoch, i.Generation, i.TargetMillicores, *usage.UsageUS, st}, true
}

type pollDelta struct {
	wall                                   int64
	cpu, periods, stalls, blocked, waiting uint64
}

func (a pollCounter) until(b pollCounter) (pollDelta, bool) {
	x, y := a.stats, b.stats
	span := b.at.Sub(a.at).Microseconds()
	if a.at.IsZero() || span <= 0 || a.milli != b.milli || a.epoch != b.epoch || a.generation != b.generation ||
		a.usage > b.usage || x.Periods > y.Periods || x.ThrottledPeriods > y.ThrottledPeriods ||
		x.ThrottledUS > y.ThrottledUS || x.PressureSomeTotalUS > y.PressureSomeTotalUS {
		return pollDelta{}, false
	}
	return pollDelta{span, b.usage - a.usage, y.Periods - x.Periods, y.ThrottledPeriods - x.ThrottledPeriods, y.ThrottledUS - x.ThrottledUS, y.PressureSomeTotalUS - x.PressureSomeTotalUS}, true
}

// Keep the closing boundary of one successful unchanged read. Discontinuities
// invalidate the pair. Missing data is never reported as an idle interval.
type pollPressure struct {
	state    *managedCPU
	previous pollCounter
}

func (p *pollPressure) begin(ctx context.Context) func(bool) {
	prev := p.previous
	p.previous = pollCounter{}
	start, ok := p.state.pollCounter(ctx)
	if !ok {
		return nil
	}
	return func(unchanged bool) {
		if !unchanged {
			return
		}
		end, ok := p.state.pollCounter(ctx)
		if !ok {
			return
		}
		read, ok := start.until(end)
		if !ok {
			return
		}
		p.previous = end
		rest, ok := prev.until(start)
		if !ok {
			return
		}
		fmt.Fprintf(os.Stderr, "dsga_poll_cgroup milli=%d publish=%d,%d,%d,%d,%d,%d between=%d,%d,%d,%d,%d,%d\n",
			end.milli, read.wall, read.cpu, read.periods, read.stalls, read.blocked, read.waiting,
			rest.wall, rest.cpu, rest.periods, rest.stalls, rest.blocked, rest.waiting)
	}
}
