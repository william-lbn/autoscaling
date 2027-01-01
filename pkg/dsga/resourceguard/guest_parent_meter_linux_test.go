//go:build linux

package resourceguard

import "testing"

func TestReapingServiceLabels(t *testing.T) {
	for name, expect := range map[string]serviceClass{
		"acpid": classPower, "udevd": classDevices, "vector": classMetrics,
		"udhcpc": classNetwork, "sh": classLauncher, "flock": classLauncher, "vector extra": classOther,
	} {
		if guestServiceClass(name) != expect {
			t.Fatal("wrong fixed class")
		}
	}
	for pid, want := range map[int]serviceClass{1: classSupervisor, 11: classLauncher} {
		_, v, ok := guestServiceStat(pid, serviceFixture(pid, "busybox", "0", "0 1 0 0", "8"))
		if !ok || v.class != want {
			t.Fatal("multicall supervisor identity")
		}
	}
}

func TestReapingServiceStableParent(t *testing.T) {
	snap := func(base int64) guestServiceSnapshot {
		return guestServiceSnapshot{tasks: map[systemProcess]guestServiceMeter{
			{pid: 1, ticks: 1}:  {class: classSupervisor, self: base, children: 17 * base},
			{pid: 20, ticks: 3}: {class: classCompute, self: 3 * base, children: 9 * base},
			{pid: 30, ticks: 4}: {class: classCompute, self: 4 * base, children: 5 * base},
		}}
	}
	w, ok := compareGuestServices(snap(2), snap(3))
	if !ok || w.matched != 3 || w.present[classCompute] != 2 || w.present[classSupervisor] != 1 ||
		w.reaped[classSupervisor] != 17 || w.reaped[classCompute] != 14 || w.waited != 31 ||
		w.ticks[classSupervisor] != 1 || w.ticks[classCompute] != 7 {
		t.Fatal(w)
	}
}

func TestReapingServiceRejectChangedIdentity(t *testing.T) {
	key := systemProcess{pid: 11, ticks: 1}
	a := guestServiceSnapshot{tasks: map[systemProcess]guestServiceMeter{key: {class: classPower, self: 2, children: 10}}}
	for _, next := range []guestServiceMeter{{class: classPower, self: 3, children: 9}, {class: classDevices, self: 3, children: 18}, {class: serviceClasses, self: 3, children: 12}} {
		w, ok := compareGuestServices(a, guestServiceSnapshot{tasks: map[systemProcess]guestServiceMeter{key: next}})
		if !ok || w.skipped != 1 || w.matched != 0 || w.waited != 0 || w.present != [serviceClasses]int64{} || w.reaped != [serviceClasses]int64{} {
			t.Fatal(w)
		}
	}
	key.ticks++
	w, ok := compareGuestServices(a, guestServiceSnapshot{tasks: map[systemProcess]guestServiceMeter{key: {class: classPower, self: 4, children: 40}}})
	if !ok || w.joined != 1 || w.lost != 1 || w.waited != 0 || w.matched != 0 {
		t.Fatal(w)
	}
}

func TestReapingServiceSummaryCompatibility(t *testing.T) {
	w := guestServiceWindow{}
	w.ticks[classDevices], w.ticks[classPower] = 2, 3
	w.ticks[classNetwork], w.ticks[classOther], w.ticks[classMetrics], w.ticks[classLauncher] = 5, 7, 11, 13
	ticks := w.summaryTicks()
	if ticks[classDevices] != 5 || ticks[classOther] != 36 || w.ticks[classOther] != 7 || w.ticks[classDevices] != 2 {
		t.Fatal(ticks)
	}
}
