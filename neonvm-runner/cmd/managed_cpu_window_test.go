package main

import (
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/prometheus/client_golang/prometheus"
)

// Numerical records only. No Guest, network, cgroup access, or change command.
func windowReading() runnercpu.Observation {
	return runnercpu.Observation{
		ProtocolVersion: runnercpu.ProtocolVersion, Scope: runnercpu.Scope,
		Identity: cpuFixtureIdentity(), NodeCommitment: cpuNodeFactFixture(),
		Generation: 7, CgroupDevice: 2, CgroupInode: 3, QEMUPID: 4, QEMUStartTicks: 5,
		ObservedBootTimeNS: 1_000_000_000,
		QuotaUS:            50_000, PeriodUS: 100_000, Weight: 30,
		CommittedMillicores: 1250, MaximumMillicores: 1250, TargetMillicores: 500,
		OnlineVCPUs: 1, MaximumVCPUs: 2,
		Statistics: runnercpu.Statistics{Periods: 50, ThrottledPeriods: 4,
			ThrottledUS: 1 << 54, PressureSomeTotalUS: 1 << 54},
	}
}

func windowMetrics(t *testing.T, w *managedCPUWindow) map[string]float64 {
	t.Helper()
	r := prometheus.NewPedanticRegistry()
	if err := r.Register(w); err != nil {
		t.Fatal(err)
	}
	rows, err := r.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]float64)
	for _, row := range rows {
		if len(row.Metric) != 1 || len(row.Metric[0].Label) != 0 || row.Metric[0].Gauge == nil {
			t.Fatalf("unexpected identity, metric type or series count on %s", row.GetName())
		}
		out[row.GetName()] = row.Metric[0].GetGauge().GetValue()
	}
	return out
}

func TestManagedCPUWindowFractionalReadback(t *testing.T) {
	// A scrape is a snapshot only. This state has no kernel, authority or Guest.
	s := new(managedCPU)
	w := managedCPUCallbacks(s).cpuWindow
	if w != &s.window {
		t.Fatal("managed metrics not bound to their original state")
	}
	if m := windowMetrics(t, w); len(m) != 1 || m["neonvm_runner_cpu_window_available"] != 0 {
		t.Fatal("published CPU facts before first read", m)
	}
	o := windowReading()
	w.record(&o, o.ObservedBootTimeNS-500_000_000, time.Now())
	m := windowMetrics(t, w)
	if _, ok := m["neonvm_runner_cpu_window_throttled_seconds"]; ok || len(m) != 7 ||
		m["neonvm_runner_cpu_quota_seconds"] != .05 || m["neonvm_runner_cpu_period_seconds"] != .1 ||
		m["neonvm_runner_cpu_committed_cores"] != 1.25 || m["neonvm_runner_cpu_guest_online_vcpus"] != 1 {
		t.Fatal("mixed Guest topology, Pod reservation, CPU bandwidth or missing delta", m)
	}
	o.ObservedBootTimeNS += 2_000_000_000
	o.NodeCommitment.LedgerSequence++
	o.NodeCommitment.CommittedMillicores++
	o.Statistics.Periods += 20
	o.Statistics.ThrottledPeriods += 15
	o.Statistics.ThrottledUS += 3_000_001
	o.Statistics.PressureSomeTotalUS++
	w.record(&o, o.ObservedBootTimeNS-250_000_000, time.Now())
	// Integer subtraction precedes conversion even for long-lived cgroups.
	o.Statistics = runnercpu.Statistics{}
	m = windowMetrics(t, w)
	if len(m) != 13 || m["neonvm_runner_cpu_window_available"] != 1 ||
		m["neonvm_runner_cpu_window_min_seconds"] != 1.75 ||
		m["neonvm_runner_cpu_window_max_seconds"] != 2.5 ||
		m["neonvm_runner_cpu_window_periods"] != 20 ||
		m["neonvm_runner_cpu_window_throttled_periods"] != 15 ||
		m["neonvm_runner_cpu_window_throttled_seconds"] != 3.000001 ||
		m["neonvm_runner_cpu_window_pressure_some_seconds"] != .000001 {
		t.Fatal("lost counter precision or clamped throttled time to elapsed time", m)
	}
}

func TestManagedCPUWindowNeverJoinsDifferentSources(t *testing.T) {
	for name, mutate := range map[string]func(*runnercpu.Observation){
		"boot":       func(o *runnercpu.Observation) { o.Identity.RunnerBootID = o.Identity.Incarnation },
		"qemu":       func(o *runnercpu.Observation) { o.QEMUStartTicks++ },
		"group":      func(o *runnercpu.Observation) { o.CgroupInode++ },
		"generation": func(o *runnercpu.Observation) { o.Generation++ },
		"ledger":     func(o *runnercpu.Observation) { o.NodeCommitment.LedgerOrigin = o.Identity.Incarnation },
		"commitment": func(o *runnercpu.Observation) { o.CommittedMillicores++ },
		"quota":      func(o *runnercpu.Observation) { o.QuotaUS = 75_000; o.TargetMillicores = 750 },
		"weight":     func(o *runnercpu.Observation) { o.Weight++ },
		"clock":      func(o *runnercpu.Observation) { o.ObservedBootTimeNS-- },
	} {
		var w managedCPUWindow
		o := windowReading()
		w.record(&o, o.ObservedBootTimeNS, time.Now())
		o.ObservedBootTimeNS++
		mutate(&o)
		w.record(&o, o.ObservedBootTimeNS, time.Now())
		if s := w.span.Load(); s == nil || s.first != o || s.last != o {
			t.Fatalf("did not open a new interval after %s changed", name)
		}
	}
}

func TestManagedCPUWindowDetectsMidIntervalResets(t *testing.T) {
	for name, decrease := range map[string]func(*runnercpu.Statistics){
		"periods":   func(v *runnercpu.Statistics) { v.Periods-- },
		"throttled": func(v *runnercpu.Statistics) { v.ThrottledPeriods-- },
		"time":      func(v *runnercpu.Statistics) { v.ThrottledUS-- },
		"pressure":  func(v *runnercpu.Statistics) { v.PressureSomeTotalUS-- },
	} {
		var w managedCPUWindow
		o := windowReading()
		w.record(&o, o.ObservedBootTimeNS, time.Now())
		o.Statistics.Periods += 10
		o.Statistics.ThrottledPeriods += 5
		o.Statistics.ThrottledUS += 3
		o.Statistics.PressureSomeTotalUS += 2
		o.ObservedBootTimeNS++
		w.record(&o, o.ObservedBootTimeNS, time.Now())
		o.ObservedBootTimeNS++
		decrease(&o.Statistics)
		w.record(&o, o.ObservedBootTimeNS, time.Now())
		if s := w.span.Load(); s == nil || s.first != o || s.last != o {
			t.Fatalf("accepted %s rollback above the initial baseline", name)
		}
	}
}

func TestManagedCPUWindowDropsUnconfirmedValues(t *testing.T) {
	for name, invalidate := range map[string]func(*runnercpu.Observation){
		"pending":    func(o *runnercpu.Observation) { o.Pending = true },
		"generation": func(o *runnercpu.Observation) { o.Generation = 0 },
		"clock":      func(o *runnercpu.Observation) { o.ObservedBootTimeNS = 0 },
		"topology":   func(o *runnercpu.Observation) { o.OnlineVCPUs++ },
		"commitment": func(o *runnercpu.Observation) { o.NodeCommitment.CommittedMillicores = 1 },
	} {
		var w managedCPUWindow
		o := windowReading()
		w.record(&o, o.ObservedBootTimeNS, time.Now())
		invalidate(&o)
		w.record(&o, o.ObservedBootTimeNS, time.Now())
		if w.span.Load() != nil {
			t.Fatalf("retained stale facts for %s", name)
		}
	}
	var w managedCPUWindow
	o := windowReading()
	w.record(&o, o.ObservedBootTimeNS, time.Now())
	o.ObservedBootTimeNS++
	w.record(&o, o.ObservedBootTimeNS, time.Now())
	m := windowMetrics(t, &w)
	if v, ok := m["neonvm_runner_cpu_window_pressure_some_seconds"]; !ok || v != 0 || m["neonvm_runner_cpu_window_available"] != 1 {
		t.Fatal("lost a measured zero", m)
	}
	w.reset()
	if len(windowMetrics(t, &w)) != 1 {
		t.Fatal("retained counters after a failed read")
	}
}

func TestManagedCPUWindowRequiresOrderedAcquisition(t *testing.T) {
	var w managedCPUWindow
	o := windowReading()
	end := o.ObservedBootTimeNS
	w.record(&o, end-1, time.Now())
	o.ObservedBootTimeNS++
	w.record(&o, end-1, time.Now())
	if s := w.span.Load(); s == nil || s.first != o {
		t.Fatal("overlapping reads joined into a false interval")
	}
	w.record(&o, o.ObservedBootTimeNS+1, time.Now())
	if w.span.Load() != nil {
		t.Fatal("inverted clock accepted")
	}
	w.record(&o, 0, time.Now())
	if w.span.Load() != nil {
		t.Fatal("unknown start treated as the beginning of the boot")
	}
}
