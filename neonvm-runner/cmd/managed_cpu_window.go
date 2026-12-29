package main

import (
	"sync/atomic"
	"time"

	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/prometheus/client_golang/prometheus"
)

// A scrape must never trigger a CPU action, a Guest call, or a journal write.
// Only the existing, serialized original-Runner readback path publishes samples.
// Keep identity in memory for comparisons, never in metric names or labels.
type managedCPUWindow struct {
	span atomic.Pointer[cpuReadbackSpan]
}

type cpuReadbackSpan struct {
	first, last               runnercpu.Observation
	firstStartNS, lastStartNS uint64
	received                  time.Time
}

func (w *managedCPUWindow) reset() { w.span.Store(nil) }

func (w *managedCPUWindow) record(current *runnercpu.Observation, before uint64, now time.Time) {
	if current == nil || current.Pending || before == 0 || before > current.ObservedBootTimeNS ||
		current.Generation <= 0 || current.Validate() != nil || now.IsZero() {
		w.reset()
		return
	}
	next := &cpuReadbackSpan{first: *current, last: *current, firstStartNS: before, lastStartNS: before, received: now}
	if old := w.span.Load(); old != nil && before > old.last.ObservedBootTimeNS && sameCPUInterval(&old.last, current) {
		next.first = old.first
		next.firstStartNS = old.firstStartNS
	}
	w.span.Store(next)
}

// Compare against the last observation, not just the baseline. A counter that
// falls partway through a window must not silently produce a plausible delta.
// Other Pods can advance the node ledger while our own commitment is unchanged.
func sameCPUInterval(a, b *runnercpu.Observation) bool {
	x, y := a.Statistics, b.Statistics
	return a.Identity == b.Identity && a.Generation == b.Generation &&
		a.NodeCommitment.LedgerOrigin == b.NodeCommitment.LedgerOrigin &&
		a.NodeCommitment.LedgerSequence <= b.NodeCommitment.LedgerSequence &&
		a.CgroupDevice == b.CgroupDevice && a.CgroupInode == b.CgroupInode &&
		a.QEMUPID == b.QEMUPID && a.QEMUStartTicks == b.QEMUStartTicks &&
		a.QuotaUS == b.QuotaUS && a.PeriodUS == b.PeriodUS && a.Weight == b.Weight &&
		a.CommittedMillicores == b.CommittedMillicores && a.MaximumMillicores == b.MaximumMillicores &&
		a.TargetMillicores == b.TargetMillicores && a.OnlineVCPUs == b.OnlineVCPUs &&
		a.MaximumVCPUs == b.MaximumVCPUs && a.ObservedBootTimeNS < b.ObservedBootTimeNS &&
		x.Periods <= y.Periods && x.ThrottledPeriods <= y.ThrottledPeriods &&
		x.ThrottledUS <= y.ThrottledUS && x.PressureSomeTotalUS <= y.PressureSomeTotalUS
}

func cpuWindowDesc(suffix, help string) *prometheus.Desc {
	return prometheus.NewDesc("neonvm_runner_cpu_"+suffix, help, nil, nil)
}

var (
	cpuHaveInterval   = cpuWindowDesc("window_available", "Whether two or more original Runner CPU reads form a comparable interval. Check observation age separately.")
	cpuReadAge        = cpuWindowDesc("observation_age_seconds", "Time since the last confirmed original Runner CPU observation was received.")
	cpuReadQuota      = cpuWindowDesc("quota_seconds", "Observed cgroup CPU bandwidth quota per period, including Runner and QEMU costs.")
	cpuReadPeriod     = cpuWindowDesc("period_seconds", "Observed cgroup CPU bandwidth period.")
	cpuReadWeight     = cpuWindowDesc("weight", "Observed relative CPU scheduling weight.")
	cpuReadCommit     = cpuWindowDesc("committed_cores", "CPU commitment of this Runner Pod in cores.")
	cpuReadOnline     = cpuWindowDesc("guest_online_vcpus", "Online virtual CPUs observed in the Guest.")
	cpuSpanMin        = cpuWindowDesc("window_min_seconds", "Lower bound on elapsed boot time between the two CPU counter samples.")
	cpuSpanMax        = cpuWindowDesc("window_max_seconds", "Upper bound on elapsed boot time between the two CPU counter samples.")
	cpuSpanPeriods    = cpuWindowDesc("window_periods", "Cgroup CPU periods during this observation interval.")
	cpuSpanLimited    = cpuWindowDesc("window_throttled_periods", "Throttled cgroup periods during this observation interval.")
	cpuSpanThrottling = cpuWindowDesc("window_throttled_seconds", "Accumulated cgroup throttled time in the interval. This may exceed elapsed time.")
	cpuSpanPressure   = cpuWindowDesc("window_pressure_some_seconds", "Accumulated CPU pressure some time for the cgroup in this interval.")
)

func (w *managedCPUWindow) Describe(c chan<- *prometheus.Desc) {
	for _, d := range []*prometheus.Desc{cpuHaveInterval, cpuReadAge, cpuReadQuota, cpuReadPeriod,
		cpuReadWeight, cpuReadCommit, cpuReadOnline, cpuSpanMin, cpuSpanMax, cpuSpanPeriods,
		cpuSpanLimited, cpuSpanThrottling, cpuSpanPressure} {
		c <- d
	}
}

func (w *managedCPUWindow) Collect(c chan<- prometheus.Metric) {
	// These gauges describe the most recent window. They may reset together
	// after a resize, a read failure or a process change. Never impute zero
	// pressure for a missing second reading.
	emit := func(d *prometheus.Desc, value float64) {
		c <- prometheus.MustNewConstMetric(d, prometheus.GaugeValue, value)
	}
	s := w.span.Load()
	if s == nil {
		emit(cpuHaveInterval, 0)
		return
	}
	emit(cpuReadAge, time.Since(s.received).Seconds())
	emit(cpuReadQuota, float64(s.last.QuotaUS)/1e6)
	emit(cpuReadPeriod, float64(s.last.PeriodUS)/1e6)
	emit(cpuReadWeight, float64(s.last.Weight))
	emit(cpuReadCommit, float64(s.last.CommittedMillicores)/1e3)
	emit(cpuReadOnline, float64(s.last.OnlineVCPUs))
	elapsed := s.last.ObservedBootTimeNS - s.first.ObservedBootTimeNS
	if elapsed == 0 {
		emit(cpuHaveInterval, 0)
		return
	}
	emit(cpuHaveInterval, 1)
	emit(cpuSpanMin, float64(s.lastStartNS-s.first.ObservedBootTimeNS)/1e9)
	emit(cpuSpanMax, float64(s.last.ObservedBootTimeNS-s.firstStartNS)/1e9)
	x, y := s.first.Statistics, s.last.Statistics
	emit(cpuSpanPeriods, float64(y.Periods-x.Periods))
	emit(cpuSpanLimited, float64(y.ThrottledPeriods-x.ThrottledPeriods))
	emit(cpuSpanThrottling, float64(y.ThrottledUS-x.ThrottledUS)/1e6)
	emit(cpuSpanPressure, float64(y.PressureSomeTotalUS-x.PressureSomeTotalUS)/1e6)
}
