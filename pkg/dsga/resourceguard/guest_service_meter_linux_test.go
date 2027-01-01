//go:build linux

package resourceguard

import (
	"fmt"
	"strings"
	"testing"
)

func serviceFixture(pid int, name, flags, cpu, start string) string {
	return fmt.Sprintf("%d (%s) S 1 1 1 0 0 %s 0 0 0 0 %s 0 0 1 0 %s", pid, name, flags, cpu, start)
}

func TestGuestServiceStatFields(t *testing.T) {
	k, v, ok := guestServiceStat(34, serviceFixture(34, "dsga-resource-s", "0", "19 2 6 8", "77"))
	if !ok || k.pid != 34 || k.ticks != 77 || v.class != classHelper || v.self != 21 || v.children != 14 {
		t.Fatal("stat positions")
	}
	_, v, ok = guestServiceStat(4, serviceFixture(4, "a ) b", "0", "0 1 2 3", "8"))
	if !ok || v.class != classOther {
		t.Fatal("unknown task classification")
	}
}

func TestGuestServiceRejectsBadSource(t *testing.T) {
	for _, s := range []string{"", "1 (", serviceFixture(2, "acpid", "0", "1 2 3 4", "8"), serviceFixture(1, "test", "2097152", "0 1 2 3", "8"),
		serviceFixture(1, "unknown", "0", "0 -1 2 3", "8"), serviceFixture(1, "unknown", "0", "0 1 2 18446744073709551615", "8")} {
		if _, _, ok := guestServiceStat(1, s); ok {
			t.Fatal("invalid source accepted")
		}
	}
}

func TestGuestServiceIdentityAndReaping(t *testing.T) {
	snap := func(data string) guestServiceSnapshot {
		return collectGuestServices([]int{1, 2, 3}, func(pid int, _ string) (string, error) {
			row := strings.Fields(strings.Split(data, ",")[pid-1])
			return serviceFixture(pid, row[0], "0", row[1]+" 1 "+row[2]+" 0", row[3]), nil
		})
	}
	a := snap("neonvmd 5 10 1,acpid 5 7 82,chronyd 8 0 33")
	b := snap("neonvmd 7 19 1,acpid 55 7 87,udevd 8 0 33")
	w, ok := compareGuestServices(a, b)
	if !ok || w.matched != 1 || w.lost != 1 || w.joined != 1 || w.skipped != 1 || w.ticks[classDaemon] != 2 || w.waited != 9 || w.ticks[classDevices] != 0 {
		t.Fatal(w)
	}
}

func TestGuestServiceUnknownIsNotIdle(t *testing.T) {
	unavailable := guestServiceSnapshot{}
	empty := collectGuestServices(nil, nil)
	if _, ok := compareGuestServices(unavailable, empty); ok {
		t.Fatal("missing group")
	}
	if _, ok := compareGuestServices(empty, collectGuestServices(make([]int, serviceMaxObservations+1), nil)); ok {
		t.Fatal("unbounded observation")
	}
	v := collectGuestServices([]int{2}, func(int, string) (string, error) { return "", fmt.Errorf("gone") })
	if w, ok := compareGuestServices(empty, v); !ok || w.skipped != 1 || w.matched != 0 {
		t.Fatal(w)
	}
}

func TestGuestServiceCounterReset(t *testing.T) {
	snap := func(ticks int64) guestServiceSnapshot {
		return guestServiceSnapshot{tasks: map[systemProcess]guestServiceMeter{{pid: 1, ticks: 85}: {class: classGuard, self: ticks}}}
	}
	w, ok := compareGuestServices(snap(90), snap(1))
	if !ok || w.matched != 0 || w.skipped != 1 || w.ticks[classGuard] != 0 {
		t.Fatal(w)
	}
}

func TestGuestServiceBoundedClasses(t *testing.T) {
	for n, c := range map[string]serviceClass{"dsga-resource-g": classGuard, "dsga-resource-s": classHelper, "neonvmd": classDaemon, "compute_ctl": classCompute, "postgres": classPostgres, "chronyd": classClock, "udevd": classDevices, "runsv": classSupervisor, "postgres-else": classOther} {
		if guestServiceClass(n) != c {
			t.Fatal("unbounded role")
		}
	}
}
