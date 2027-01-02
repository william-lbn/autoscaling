//go:build linux

package vmguard

import (
	"context"
	"testing"
)

func TestLiveBandwidthOriginalAndRuntime(t *testing.T) {
	id := Identity{VMUID: "vm"}
	if f, e := bandwidthForRead(context.Background(), id); f != nil || e != nil {
		t.Fatal("startup must use frozen source")
	}
	v := LiveBandwidth{Identity: id, Device: 9, Inode: 77, MilliCPU: 1000, PeriodUS: 100000, Current: func() bool { return true }}
	ctx := context.WithValue(context.Background(), bandwidthKey{}, BandwidthReader(func(context.Context, Identity) (LiveBandwidth, error) { return v, nil }))
	f, e := bandwidthForRead(ctx, id)
	if e != nil || f.MilliCPU != 1000 {
		t.Fatal("settled live quota lost")
	}
	g := compactCPUGroupObservation{device: 9, inode: 77, quota: "100000 100000"}
	if !g.matchesBandwidth(*f) {
		t.Fatal("valid high")
	}
	v.MilliCPU = 500
	if g.matchesBandwidth(v) {
		t.Fatal("stale high after downscale")
	}
	g.quota = "50000 100000"
	if !g.matchesBandwidth(v) || g.matchesBandwidth(*f) {
		t.Fatal("transition isolation")
	}
	v.MilliCPU = 750
	g.quota = "75000 100000"
	if !g.matchesBandwidth(v) {
		t.Fatal("non-preset target")
	}
}
func TestLiveBandwidthRejectsHierarchyDrift(t *testing.T) {
	v := LiveBandwidth{Device: 9, Inode: 77, MilliCPU: 750, PeriodUS: 100000}
	g := compactCPUGroupObservation{device: 9, inode: 77, quota: "75000 100000"}
	bad := g
	bad.device++
	if bad.matchesBandwidth(v) {
		t.Fatal("device change")
	}
	bad = g
	bad.inode++
	if bad.matchesBandwidth(v) {
		t.Fatal("inode change")
	}
	for _, q := range []string{"37500 50000", "max 100000", "75001 100000", "74999 100000", "75000", "0 0", "18446744073709551615 100000"} {
		bad = g
		bad.quota = q
		if bad.matchesBandwidth(v) {
			t.Fatal(q)
		}
	}
}
func TestLiveBandwidthNoFallbackDuringChange(t *testing.T) {
	id := Identity{VMUID: "vm"}
	ok := true
	v := LiveBandwidth{Identity: id, Device: 9, Inode: 77, MilliCPU: 500, PeriodUS: 100000, Current: func() bool { return ok }}
	ctx := context.WithValue(context.Background(), bandwidthKey{}, BandwidthReader(func(context.Context, Identity) (LiveBandwidth, error) { return v, nil }))
	if _, err := bandwidthForRead(ctx, Identity{VMUID: "other"}); err == nil {
		t.Fatal("identity changed")
	}
	f, err := bandwidthForRead(ctx, id)
	if err != nil {
		t.Fatal(err)
	}
	ok = false
	if f.valid(id) {
		t.Fatal("same-value rewrite")
	}
	if _, err = bandwidthForRead(ctx, id); err == nil {
		t.Fatal("unsettled intent silently used birth")
	}
}
