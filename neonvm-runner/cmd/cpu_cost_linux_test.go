//go:build linux

package main

import (
	"context"
	"github.com/neondatabase/autoscaling/pkg/api"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"strings"
	"testing"
)

func statFields() []string {
	fields := strings.Fields(strings.Repeat("0 ", 52))
	fields[0], fields[1], fields[2] = "21", "(guest )\n process)", "R"
	fields[13], fields[14], fields[21], fields[42] = "130", "80", "4321", "100"
	return fields
}

func TestUsageCostStat(t *testing.T) {
	value, ok := processTicks([]byte(strings.Join(statFields(), " ")), 21, 4321)
	if !ok || value != (taskTicks{130, 80, 100}) {
		t.Fatalf("wrong QEMU fields %+v", value)
	}
}
func TestUsageCostInvalidStat(t *testing.T) {
	for i, edit := range []func([]string) []string{
		func(v []string) []string { v[0] = "24"; return v },
		func(v []string) []string { v[21] = "4322"; return v },
		func(v []string) []string { v[2] = "Z"; return v },
		func(v []string) []string { v[42] = "131"; return v },
		func(v []string) []string { v[13] = "-1"; return v },
		func(v []string) []string { v[14] = "18446744073709551616"; return v },
		func(v []string) []string { return v[:42] },
		func(v []string) []string { v[1] = "no-comm"; return v },
	} {
		if _, ok := processTicks([]byte(strings.Join(edit(statFields()), " ")), 21, 4321); ok {
			t.Fatal(i)
		}
	}
}
func costPair() (costPoint, costPoint) {
	a := costPoint{receipt: runnercpu.Observation{QEMUPID: 21, QEMUStartTicks: 4321, Generation: 2, TargetMillicores: 850, ObservedBootTimeNS: 1001000}, start: 1000000, end: 1002000, groupUS: 300, runnerUS: 20, epoch: 3, task: taskTicks{110, 22, 90}}
	b := a
	b.start, b.receipt.ObservedBootTimeNS, b.end = 1001000000, 1001001000, 1001002000
	b.groupUS, b.runnerUS, b.task = 123400, 1400, taskTicks{120, 23, 98}
	return a, b
}
func TestUsageCostNoDoubleCounting(t *testing.T) {
	a, b := costPair()
	d, ok := a.until(b)
	if !ok || d != (costDelta{123100, 1380, 2, 1, 8}) {
		t.Fatal(d, ok)
	}
}
func TestUsageCostFences(t *testing.T) {
	for i, edit := range []func(*costPoint){
		func(b *costPoint) { b.epoch++ },
		func(b *costPoint) { b.receipt.Generation++ },
		func(b *costPoint) { b.receipt.TargetMillicores++ },
		func(b *costPoint) { b.receipt.QEMUStartTicks++ },
		func(b *costPoint) { b.receipt.QEMUPID++ },
		func(b *costPoint) { b.receipt.CgroupInode++ },
		func(b *costPoint) { b.receipt.Pending = true },
		func(b *costPoint) { b.start = 1002000 },
		func(b *costPoint) { b.end = b.receipt.ObservedBootTimeNS - 1 },
		func(b *costPoint) { b.start = b.receipt.ObservedBootTimeNS + 1 },
		func(b *costPoint) { b.receipt.NodeCommitment.LedgerSequence = 0 },
	} {
		a, b := costPair()
		a.receipt.NodeCommitment.LedgerSequence = 1
		b.receipt.NodeCommitment.LedgerSequence = 1
		edit(&b)
		if _, ok := a.until(b); ok {
			t.Fatal(i)
		}
	}
}
func TestUsageCostRegression(t *testing.T) {
	for i, edit := range []func(*costPoint){
		func(b *costPoint) { b.groupUS = 299 },
		func(b *costPoint) { b.runnerUS = 19 },
		func(b *costPoint) { b.task.user = 109 },
		func(b *costPoint) { b.task.system = 21 },
		func(b *costPoint) { b.task.guest = 89 },
		func(b *costPoint) { b.task.guest = 101 },
	} {
		a, b := costPair()
		edit(&b)
		if _, ok := a.until(b); ok {
			t.Fatal(i)
		}
	}
}
func TestUsageCostBrokenRead(t *testing.T) {
	var s managedCPU
	calls := 0
	s.observeCost = func(_ context.Context, _ cpuSampleStart, v *api.VCPUCgroup) {
		if v != nil {
			t.Fatal("published a failed read")
		}
		calls++
	}
	if _, err := s.sampleUsage(t.Context()); err == nil || calls != 1 {
		t.Fatal(calls)
	}
	if _, ok := readCost(0, nil); ok {
		t.Fatal("missing counter")
	}
}
