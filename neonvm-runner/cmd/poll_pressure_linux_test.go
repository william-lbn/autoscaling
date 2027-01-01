//go:build linux

package main

import (
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"testing"
	"time"
)

func TestPollCgroupDisjointIntervals(t *testing.T) {
	t0 := time.Now()
	a := pollCounter{at: t0, milli: 750, generation: 1, epoch: 42, usage: 110}
	b := a
	b.at = t0.Add(time.Second)
	b.usage = 333
	b.stats = runnercpu.Statistics{Periods: 10, ThrottledPeriods: 1, ThrottledUS: 19, PressureSomeTotalUS: 30}
	c := b
	c.at = b.at.Add(43 * time.Millisecond)
	c.usage = 813
	c.stats.ThrottledUS += 12
	c.stats.PressureSomeTotalUS += 10
	rest, ok := a.until(b)
	if !ok || rest != (pollDelta{1000000, 223, 10, 1, 19, 30}) {
		t.Fatal(rest)
	}
	pub, ok := b.until(c)
	if !ok || pub != (pollDelta{43000, 480, 0, 0, 12, 10}) {
		t.Fatal(pub)
	}
}

func TestPollCgroupDropsDiscontinuities(t *testing.T) {
	a := pollCounter{at: time.Now(), milli: 500, generation: 1, epoch: 1, usage: 18,
		stats: runnercpu.Statistics{Periods: 20, ThrottledPeriods: 5, ThrottledUS: 30, PressureSomeTotalUS: 44}}
	for _, change := range []func(*pollCounter){
		func(b *pollCounter) { b.generation++ }, func(b *pollCounter) { b.milli++ },
		func(b *pollCounter) { b.epoch++ }, func(b *pollCounter) { b.at = a.at },
		func(b *pollCounter) { b.usage-- }, func(b *pollCounter) { b.stats.Periods-- },
		func(b *pollCounter) { b.stats.ThrottledPeriods-- }, func(b *pollCounter) { b.stats.ThrottledUS-- },
		func(b *pollCounter) { b.stats.PressureSomeTotalUS-- }} {
		b := a
		b.at = a.at.Add(time.Second)
		change(&b)
		if _, ok := a.until(b); ok {
			t.Fatal("crossed invalid boundary")
		}
	}
}

func TestPollCgroupReadsOnlyOriginalKernel(t *testing.T) {
	s, g, _ := managedCPUFixture()
	s.process = nil
	s.getGuest = nil
	s.setGuest = nil
	s.persist = nil
	v, ok := s.pollCounter(t.Context())
	if !ok || v.usage != 100 || v.stats.ThrottledPeriods != 1 || v.stats.PressureSomeTotalUS != 12 || v.milli != s.intent.TargetMillicores {
		t.Fatal(v)
	}
	g.ino++
	if _, ok := s.pollCounter(t.Context()); ok {
		t.Fatal("different inode")
	}
	g.ino--
	for _, key := range []string{"cpu.stat", "cpu.max", "cpu.pressure"} {
		raw := g.files[key]
		delete(g.files, key)
		if _, ok := s.pollCounter(t.Context()); ok {
			t.Fatal("missing", key)
		}
		g.files[key] = raw
	}
	g.files["cpu.max"] = "100000 100000"
	if _, ok := s.pollCounter(t.Context()); ok || len(g.writes) != 0 {
		t.Fatal("unexpected quota or write")
	}
}

func TestPollCgroupInvalidationAndBusyWriter(t *testing.T) {
	s, _, _ := managedCPUFixture()
	p := pollPressure{state: s}
	p.begin(t.Context())(true)
	if p.previous.at.IsZero() {
		t.Fatal("no baseline")
	}
	p.begin(t.Context())(false)
	if !p.previous.at.IsZero() {
		t.Fatal("accepted a changed claim")
	}
	end := p.begin(t.Context())
	s.writeEpoch++
	end(true)
	if !p.previous.at.IsZero() {
		t.Fatal("crossed a write")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if p.begin(t.Context()) != nil {
		t.Fatal("busy writer")
	}
}
