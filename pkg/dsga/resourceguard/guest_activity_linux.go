//go:build linux

package resourceguard

import (
	"context"
	"log"
	"strconv"
	"strings"
	"time"
)

// A bounded diagnostic burst follows a confirmed topology change. These
// counters overlap (the Guard can be inside neon-system). Never sum them
// or use them as a target, a permission, or a substitute for host demand.
const (
	activityPeriod  = 15 * time.Second
	activityReports = 8
)

type guestActivity struct {
	root                                                    rootWindowReport
	services                                                guestServiceSnapshot
	at                                                      time.Time
	all, pg, system, guard, user, kernel, idle, wait, steal int64
}

func guestUsage(text string) int64 {
	value := int64(-1)
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "usage_usec" {
			continue
		}
		if len(fields) != 2 || value != -1 {
			return -1
		}
		n, err := strconv.ParseUint(fields[1], 10, 63)
		if err != nil {
			return -1
		}
		value = int64(n)
	}
	return value
}

func guestGroupUsage(path string) int64 {
	s, err := kernelText(path + "/cpu.stat")
	if err != nil {
		return -1
	}
	return guestUsage(s)
}

// Only the aggregate line is retained. Guest times in the last two
// columns are already included in user and nice. Keep kernel ticks in
// their original units; do not assume USER_HZ or a fixed CPU count.
func (s *guestActivity) readTicks(text string) {
	s.user, s.kernel, s.idle, s.wait, s.steal = -1, -1, -1, -1, -1
	line, _, _ := strings.Cut(text, "\n")
	f := strings.Fields(line)
	if len(f) < 9 || f[0] != "cpu" {
		return
	}
	var v [8]int64
	for i := range v {
		n, err := strconv.ParseUint(f[i+1], 10, 61)
		if err != nil {
			return
		}
		v[i] = int64(n)
	}
	s.user = v[0] + v[1]
	s.kernel = v[2] + v[5] + v[6]
	s.idle, s.wait, s.steal = v[3], v[4], v[7]
}

func readGuestActivity(hasSystem bool) guestActivity {
	s := guestActivity{at: time.Now(), all: guestGroupUsage("/sys/fs/cgroup"), pg: guestGroupUsage(pgCgroup), system: -1, guard: -1}
	if hasSystem {
		s.system = guestGroupUsage(systemCgroup)
		s.services = readGuestServices()
	}
	s.root, s.guard = snapshotRootWindow()
	text, _ := kernelText("/proc/stat")
	s.readTicks(text)
	return s
}

func activityDelta(old, now int64) int64 {
	if old < 0 || now < old {
		return -1
	}
	return now - old
}

func (s guestActivity) report(generation int64, prev guestActivity) {
	if generation <= 0 || !s.at.After(prev.at) {
		return
	}
	if s.system >= 0 || prev.system >= 0 {
		s.services.report(generation, prev.services)
	}
	s.root.report(generation, prev.root)
	log.Printf("DSGA_GUEST_ACTIVITY generation=%d elapsed_us=%d all_us=%d pg_us=%d system_us=%d guard_us=%d user_ticks=%d kernel_ticks=%d idle_ticks=%d wait_ticks=%d steal_ticks=%d",
		generation, s.at.Sub(prev.at).Microseconds(), activityDelta(prev.all, s.all),
		activityDelta(prev.pg, s.pg), activityDelta(prev.system, s.system), activityDelta(prev.guard, s.guard),
		activityDelta(prev.user, s.user), activityDelta(prev.kernel, s.kernel), activityDelta(prev.idle, s.idle),
		activityDelta(prev.wait, s.wait), activityDelta(prev.steal, s.steal))
}

// The topology reader is the only producer. Replace a pending notice
// when it falls behind. No disk read or log write runs in the command path.
func notifyGuestActivity(out chan int64, generation int64) {
	select {
	case out <- generation:
		return
	default:
	}
	select {
	case <-out:
	default:
	}
	select {
	case out <- generation:
	default:
	}
}

func watchGuestActivity(ctx context.Context, changes <-chan int64, hasSystem bool) {
	var generation int64
	var prev guestActivity
	var remaining int
	var next <-chan time.Time
	var t *time.Timer
	defer func() {
		if t != nil {
			t.Stop()
		}
	}()
	for {
		select {
		case <-ctx.Done():
			return
		case g, ok := <-changes:
			if !ok {
				return
			}
			if g <= generation {
				continue
			}
			if t != nil {
				t.Stop()
			}
			generation = g
			prev = readGuestActivity(hasSystem)
			remaining = activityReports
		case <-next:
			now := readGuestActivity(hasSystem)
			now.report(generation, prev)
			prev = now
			remaining--
		}
		next = nil
		if remaining > 0 {
			t = time.NewTimer(activityPeriod)
			next = t.C
		}
	}
}
