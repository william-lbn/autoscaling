package owner

import (
	"strings"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
)

// 每次读取占 200ms，两个 3 秒最短区间覆盖 6.6 秒。若按完成时刻减去
// 6 秒反推起点，就会错误放过首次取样后才生效的用户授权。
func TestCPUProposalRequiresWholeWindowAfterConsent(t *testing.T) {
	for _, late := range []bool{false, true} {
		now, c, input := proposalInput(t, 625, 1_800_000)
		c.config.GrowWindowSeconds, c.config.ShrinkWindowSeconds = 5, 7
		if late {
			c.selection.CPU.IssuedAtUnix = 144
			c.authority.Intent.IssuedAtUnix = 144
			applyProposalSelection(t, &c, &input)
		}
		const width = 200 * time.Millisecond
		const step = 3*time.Second + width
		begin := now.Add(-6250 * time.Millisecond)
		point := cpuPoint{scope: c.scope, sequence: c.sequence, generation: c.vm.Generation,
			started: begin, completed: begin.Add(width)}
		m := cpuMonitor{config: c.config, poll: c.poll, scope: c.scope, previous: &point,
			observe: func(CPUDemandObservation) {}}
		interval := input.interval
		interval.ElapsedMax = interval.ElapsedMin + 2*width
		next := point
		next.started, next.completed = point.started.Add(step), point.completed.Add(step)
		if m.evaluate(next, interval) != nil || m.windowStart != begin {
			t.Fatal("first interval must set only the baseline")
		}
		next.started, next.completed = next.started.Add(step), next.completed.Add(step)
		interval.Current.ObservedBootTimeNS += uint64(step)
		interval.Current.ObservationNonce = strings.Repeat("2", 32)
		interval.Current.Statistics.Periods += interval.Statistics.Periods
		evidence := m.evaluate(next, interval)
		if evidence == nil || evidence.signal.Kind != cpureader.DemandHigh ||
			evidence.signal.WindowMillis != 6000 || evidence.windowStart != begin || !m.windowStart.IsZero() {
			t.Fatal("triggering signal lost the initial reading or reused a spent baseline")
		}
		c.window = m.window
		target, ok := proposeCPU(next.completed, c, *evidence)
		if late && (ok || target != 0) || !late && (!ok || target != 1000) {
			t.Fatalf("late consent %v: target %d, offered %v", late, target, ok)
		}
	}
}

func TestCPUProposalInterruptedTrendClearsStart(t *testing.T) {
	_, c, input := proposalInput(t, 625, 1_500_000)
	c.config.GrowWindowSeconds, c.config.ShrinkWindowSeconds = 6, 9
	m := cpuMonitor{config: c.config, poll: c.poll, scope: c.scope,
		previous: &cpuPoint{started: input.windowStart}, observe: func(CPUDemandObservation) {}}
	p := cpuPoint{scope: c.scope, sequence: c.sequence, generation: c.vm.Generation,
		started: input.started, completed: input.completed}
	if m.evaluate(p, input.interval) != nil || m.windowStart != input.windowStart {
		t.Fatal("first high interval cannot trigger")
	}
	p.started, p.completed = p.started.Add(3*time.Second), p.completed.Add(3*time.Second)
	next := input.interval
	next.Current.ObservationNonce = strings.Repeat("2", 32)
	next.Current.ObservedBootTimeNS += uint64(3 * time.Second)
	next.Current.Statistics.Periods += next.Statistics.Periods
	next.UsageUS = 0
	if m.evaluate(p, next) != nil || m.windowStart != input.started {
		t.Fatal("direction change must use the adjacent sample as its own start")
	}
	m.resetBaseline()
	if m.previous != nil || !m.windowStart.IsZero() || m.windowPeak != 0 {
		t.Fatal("an interrupted observation cannot contribute to the next window")
	}
}

// 两组最后一次读数都为零。以 125m 为相邻档，100m 会重新命中 800‰，
// 而 99m 可以安全下降。两档跨度相同，决定性差异只能来自连续实测。
func TestCPUProposalSparseDownshiftUsesWindowPeak(t *testing.T) {
	for _, peak := range []uint64{0, 99, 100} {
		_, c, input := proposalInput(t, 625, peak*3000)
		c.config.ShrinkWindowSeconds = 6
		c.selection.CPU.MinimumMillicores, c.authority.Intent.MinimumMillicores = 125, 125
		c.selection.CPU.QualifiedMillicores[0], c.authority.Intent.QualifiedMillicores[0] = 125, 125
		applyProposalSelection(t, &c, &input)
		m := cpuMonitor{config: c.config, poll: c.poll, scope: c.scope,
			previous: &cpuPoint{started: input.windowStart}, observe: func(CPUDemandObservation) {}}
		p := cpuPoint{scope: c.scope, sequence: c.sequence, generation: c.vm.Generation,
			started: input.started, completed: input.completed}
		if m.evaluate(p, input.interval) != nil || m.windowPeak != peak {
			t.Fatal("missing first low interval")
		}
		p.started, p.completed = p.started.Add(3*time.Second), p.completed.Add(3*time.Second)
		last := input.interval
		last.Current.ObservationNonce = strings.Repeat("2", 32)
		last.Current.ObservedBootTimeNS += uint64(3 * time.Second)
		last.Current.Statistics.Periods += last.Statistics.Periods
		last.UsageUS = 0
		e := m.evaluate(p, last)
		if e == nil || e.signal.Kind != cpureader.DemandLow || e.windowPeak != peak ||
			e.signal.UpperMillicores != 0 || m.windowPeak != 0 {
			t.Fatal("lost window peak or retained a consumed interval")
		}
		c.window = m.window
		target, ok := proposeCPU(p.completed, c, *e)
		if peak < 100 && (!ok || target != 125) || peak >= 100 && (ok || target != 0) {
			t.Fatalf("peak %dm: target %d, offered %v", peak, target, ok)
		}
	}
}
