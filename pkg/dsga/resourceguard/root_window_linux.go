//go:build linux

package resourceguard

import (
	"log"
	"sync"
)

// Process CPU while at least one state/process read is active. This is
// temporal overlap, not exclusive CPU cost. Concurrent reads must not
// multiply the same CPU time, even when a request spans report boundaries.
type rootCPUWindow struct {
	active, starts, covered, last int64
	invalid                       bool
}

func (w *rootCPUWindow) mark(delta, now int64) {
	if now < 0 || w.last < 0 || now < w.last {
		w.invalid = true
	} else if w.active > 0 {
		w.covered += now - w.last
	}
	w.last = now
	w.active += delta
	if delta > 0 {
		w.starts++
	}
	if w.active < 0 {
		w.active = 0
		w.invalid = true
	}
}

func (w *rootCPUWindow) snapshot(now int64) (int64, int64) {
	w.mark(0, now)
	n, ns := w.starts, w.covered
	if w.invalid {
		ns = -1
	}
	w.starts, w.covered, w.invalid = 0, 0, false
	return n, ns
}

var rootActivity struct {
	sync.Mutex
	window rootCPUWindow
}

func markRootRead(delta int64) {
	rootActivity.Lock()
	rootActivity.window.mark(delta, nativeGuardCPU())
	rootActivity.Unlock()
}

type rootWindowReport struct {
	starts, active, coveredNS, hits, misses, rejected int64
}

func snapshotRootWindow() (rootWindowReport, int64) {
	rootActivity.Lock()
	defer rootActivity.Unlock()
	now := nativeGuardCPU()
	n, ns := rootActivity.window.snapshot(now)
	r := rootWindowReport{starts: n, active: rootActivity.window.active, coveredNS: ns, hits: guestRuntime.hits.Load(), misses: guestRuntime.misses.Load(), rejected: guestRuntime.rejected.Load()}
	if now < 0 {
		return r, -1
	}
	return r, now / 1000
}

func (r rootWindowReport) report(generation int64, prev rootWindowReport) {
	us := int64(-1)
	if r.coveredNS >= 0 {
		us = r.coveredNS / 1000
	}
	log.Printf("DSGA_GUEST_ROOT_COST generation=%d starts=%d active=%d overlap_us=%d decode_hits=%d decode_misses=%d decode_rejected=%d", generation, r.starts, r.active, us, activityDelta(prev.hits, r.hits), activityDelta(prev.misses, r.misses), activityDelta(prev.rejected, r.rejected))
}
