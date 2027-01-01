package vmguard

import (
	"context"
	"fmt"
	"os"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// No observation or authorization survives a tick here. This key only
// identifies redundant polling after an identical, fully verified publication.
type steadySource struct {
	owner                     journal.Owner
	lease, claimVersion       string
	sequence, journalSequence control.Uint64
	generation                int64
	milliCPU                  uint32
}

func (r *Runner) idleSource(vm *vmv1.VirtualMachine, m journal.Model, lease, rv string, seq control.Uint64) steadySource {
	if vm == nil || vm.Generation <= 0 || vm.DeletionTimestamp != nil || vm.Status.Phase != vmv1.VmRunning ||
		vm.Status.Node != r.node || vm.Status.PodName != r.pod || m.Active != nil || m.Migration != nil ||
		r.birth.ProtocolVersion != 2 || r.birth.InitialMode == nil || r.birth.InitialMode.FixedMemory ||
		vm.Spec.Guest.CPUs.Use == 0 || seq == 0 || rv == "" || lease == "" {
		return steadySource{}
	}
	// Use is only a pacing hint. The controller still samples the actual
	// cgroup, including all Runner and Guest work, to make scaling decisions.
	return steadySource{owner: m.Owner, lease: lease, claimVersion: rv, sequence: seq,
		journalSequence: m.Sequence, generation: vm.Generation, milliCPU: uint32(vm.Spec.Guest.CPUs.Use)}
}

type runnerMeter interface{ runnerCPU() (time.Duration, bool) }
type steadySample struct {
	source           steadySource
	start            time.Time
	advance, publish time.Duration
	unchanged        bool
}
type quietWindow struct {
	source     steadySource
	start, due time.Time
	remaining  int
}
type steadyPoll struct {
	observe func(context.Context) func(bool)
	meter   runnerMeter
	window  quietWindow
	stats   steadyTotals
}

// The per-tick CPU budget selects between ordinary polling and bounded
// idle polling. Do not continually retune the period using one expensive
// read. No change to dispatch, command deadlines or the maximum idle gap.
func (s steadySample) interval() time.Duration {
	if !s.unchanged || s.source.milliCPU == 0 || s.advance < 0 || s.publish <= 0 {
		return 0
	}
	budget := time.Duration(s.source.milliCPU) * time.Second / 20000
	if s.publish <= budget-s.advance {
		return 0
	}
	return compactDispatchInterval
}

func (w *quietWindow) arm(s steadySample) {
	*w = quietWindow{}
	if span := s.interval(); span > 0 {
		*w = quietWindow{source: s.source, start: s.start, due: s.start.Add(span), remaining: int(span/time.Second) - 1}
	}
}
func (w *quietWindow) skip(s steadySample, now time.Time) bool {
	// The dispatch ticker is periodic. Adding a whole tick after the
	// authority read double-counts the time spent on the read. Bound by
	// both the number of ticks and an absolute monotonic deadline. A late
	// wake or an authority read consuming an entire tick forces a poll.
	if w.remaining <= 0 || s.source.milliCPU == 0 || w.source != s.source ||
		s.start.Before(w.start) || now.Before(s.start) || now.Sub(s.start) >= time.Second || !now.Before(w.due) {
		*w = quietWindow{}
		return false
	}
	w.remaining--
	return true
}

// Restricted operational counters, no identities, credentials or payloads.
type steadyTotals struct {
	ticks, eligible, coalesced, unchanged int
	advance, publish                      time.Duration
}

func (t *steadyTotals) add(s steadySample, skipped bool) {
	t.ticks++
	if s.source.milliCPU != 0 {
		t.eligible++
	}
	if skipped {
		t.coalesced++
	}
	if s.unchanged {
		t.unchanged++
	}
	t.advance += s.advance
	t.publish += s.publish
	if t.ticks == 16 {
		fmt.Fprintf(os.Stderr, "dsga_runner_poll ticks=%d eligible=%d coalesced=%d unchanged=%d advance_us=%d publish_us=%d\n",
			t.ticks, t.eligible, t.coalesced, t.unchanged, t.advance.Microseconds(), t.publish.Microseconds())
		*t = steadyTotals{}
	}
}
