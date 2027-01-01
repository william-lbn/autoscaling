//go:build linux

package resourceguard

import (
	"log"
	"strconv"
	"strings"
)

// Process names are only diagnostic hints. Never use them for identity or
// authorization. The raw comm, PIDs and command lines must not enter logs.
type serviceClass uint8

const (
	classGuard serviceClass = iota
	classHelper
	classDaemon
	classCompute
	classPostgres
	classClock
	classDevices
	classSupervisor
	classOther
	classNetwork
	classMetrics
	classLauncher
	classPower
	serviceClasses
	serviceMaxObservations = 128
)

func guestServiceClass(comm string) serviceClass {
	switch comm {
	case "dsga-resource-g", "dsga-resource-guard":
		return classGuard
	case "dsga-resource-s", "dsga-resource-service":
		return classHelper
	case "neonvmd":
		return classDaemon
	case "compute_ctl":
		return classCompute
	case "postgres":
		return classPostgres
	case "chronyd", "chrony":
		return classClock
	case "udhcpc", "dhcpcd":
		return classNetwork
	case "vector":
		return classMetrics
	case "flock", "sh", "ash", "vmstart", "busybox":
		return classLauncher
	case "acpid":
		return classPower
	case "udevd", "systemd-udevd":
		return classDevices
	case "runsv", "runsvdir", "runit", "supervisord", "init", "tini", "s6-supervise":
		return classSupervisor
	default:
		return classOther
	}
}

type guestServiceMeter struct {
	class    serviceClass
	self     int64
	children int64
}
type guestServiceSnapshot struct {
	tasks   map[systemProcess]guestServiceMeter
	skipped int
}

func guestServiceStat(pid int, line string) (systemProcess, guestServiceMeter, bool) {
	key, kernel, err := bootProcessStat(line, pid)
	if err != nil || kernel {
		return key, guestServiceMeter{}, false
	}
	i, j := strings.Index(line, " ("), strings.LastIndexByte(line, ')')
	if i+2 >= j {
		return key, guestServiceMeter{}, false
	}
	f := strings.Fields(line[j+1:])
	var ticks [4]int64
	for n := range ticks {
		// utime, stime, cutime, cstime. The latter pair includes waited-for
		// children and can span earlier intervals. Keep it entirely separate.
		v, e := strconv.ParseUint(f[11+n], 10, 54)
		if e != nil {
			return key, guestServiceMeter{}, false
		}
		ticks[n] = int64(v)
	}
	class := guestServiceClass(line[i+2 : j])
	// PID 1 is the boot supervisor even when its comm is busybox.
	if pid == 1 && (class == classLauncher || class == classOther) {
		class = classSupervisor
	}
	return key, guestServiceMeter{class, ticks[0] + ticks[1], ticks[2] + ticks[3]}, true
}

func collectGuestServices(pids []int, read func(int, string) (string, error)) guestServiceSnapshot {
	if len(pids) > serviceMaxObservations {
		return guestServiceSnapshot{skipped: len(pids)}
	}
	snap := guestServiceSnapshot{tasks: make(map[systemProcess]guestServiceMeter, len(pids))}
	for _, pid := range pids {
		line, e := read(pid, "stat")
		k, t, ok := guestServiceStat(pid, line)
		if e != nil || !ok {
			snap.skipped++
			continue
		}
		snap.tasks[k] = t
	}
	return snap
}

func readGuestServices() guestServiceSnapshot {
	pids, err := groupPIDs(systemCgroup)
	if err != nil {
		return guestServiceSnapshot{}
	}
	return collectGuestServices(pids, bootProcText)
}

type guestServiceWindow struct {
	ticks, reaped, present         [serviceClasses]int64
	waited                         int64
	joined, lost, skipped, matched int
}

func compareGuestServices(a, b guestServiceSnapshot) (guestServiceWindow, bool) {
	if a.tasks == nil || b.tasks == nil || len(a.tasks) > serviceMaxObservations || len(b.tasks) > serviceMaxObservations {
		return guestServiceWindow{}, false
	}
	w := guestServiceWindow{skipped: a.skipped + b.skipped}
	for k, v := range b.tasks {
		last, ok := a.tasks[k]
		if !ok {
			w.joined++
			continue
		}
		delta, children := activityDelta(last.self, v.self), activityDelta(last.children, v.children)
		if last.class != v.class || v.class >= serviceClasses || delta < 0 || children < 0 {
			w.skipped++
			continue
		}
		w.ticks[v.class] += delta
		w.reaped[v.class] += children
		w.present[v.class]++
		w.waited += children
		w.matched++
	}
	for k := range a.tasks {
		if _, ok := b.tasks[k]; !ok {
			w.lost++
		}
	}
	return w, true
}

func (w guestServiceWindow) summaryTicks() [serviceClasses]int64 {
	t := w.ticks
	// Preserve the original summary schema and totals for existing readers.
	t[classDevices] += t[classPower]
	t[classOther] += t[classNetwork] + t[classMetrics] + t[classLauncher]
	return t
}

func (now guestServiceSnapshot) report(generation int64, previous guestServiceSnapshot) {
	w, ok := compareGuestServices(previous, now)
	if !ok {
		log.Printf("DSGA_GUEST_SERVICES generation=%d unavailable=1", generation)
		return
	}
	// Self and waited-for CPU can overlap. Only report aggregates for
	// processes with the same boot identity and class in both snapshots.
	// Never expose process names, PIDs, command lines or environment.
	log.Printf("DSGA_GUEST_PARENTS generation=%d stable=%v self=%v waited=%v", generation, w.present, w.ticks, w.reaped)
	t := w.summaryTicks()
	log.Printf("DSGA_GUEST_SERVICES generation=%d matched=%d skipped=%d joined=%d lost=%d guard_ticks=%d helper_ticks=%d daemon_ticks=%d compute_ticks=%d pg_ticks=%d clock_ticks=%d device_ticks=%d supervisor_ticks=%d other_ticks=%d waited_ticks=%d",
		generation, w.matched, w.skipped, w.joined, w.lost, t[classGuard], t[classHelper], t[classDaemon], t[classCompute], t[classPostgres], t[classClock], t[classDevices], t[classSupervisor], t[classOther], w.waited)
}
