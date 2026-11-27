package resourceguard

import (
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
	"testing"
)

func TestHugeTLBSysfsTotalIncludesSurplus(t *testing.T) {
	for _, tc := range []struct {
		name                              string
		nr, surplus, free, reserved, want uint64
	}{
		{"legacy-zero", 0, 0, 0, 0, 0},
		{"legacy-used-reserved", 10, 0, 5, 3, 8},
		{"surplus-subset-not-extra-pool", 10, 2, 5, 3, 8},
		{"full-reservation", 10, 2, 10, 10, 10},
		{"max-does-not-double-overflow", math.MaxUint64, 1, math.MaxUint64, math.MaxUint64, math.MaxUint64},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, e := hugetlbSysfsUsedReservedPages(tc.nr, tc.surplus, tc.free, tc.reserved)
			if e != nil || got != tc.want {
				t.Fatalf("floor got=%d want=%d error=%v", got, tc.want, e)
			}
		})
	}
	bytes, e := hugetlbSysfsPoolBytes(2048, 10, 2)
	if e != nil || bytes != 20<<20 {
		t.Fatalf("sysfs total is 10 pages, got bytes=%d error=%v", bytes, e)
	}
}

func TestHugeTLBSysfsInvalidOrUnknownCounterGeometry(t *testing.T) {
	for _, tc := range []struct {
		name                        string
		nr, surplus, free, reserved uint64
	}{
		{"surplus-is-not-extra-capacity", 10, 11, 0, 0},
		{"free-cannot-use-double-surplus", 10, 2, 11, 0},
		{"reservation-unfunded", 10, 2, 5, 6},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, e := hugetlbSysfsUsedReservedPages(tc.nr, tc.surplus, tc.free, tc.reserved); e == nil {
				t.Fatal("invalid sysfs counters accepted")
			}
		})
	}
	for _, tc := range []struct {
		name              string
		page, nr, surplus uint64
	}{
		{"missing-granule", 0, 0, 0},
		{"granule-overflow", math.MaxUint64, 0, 0},
		{"pool-byte-overflow", 2048, math.MaxUint64, 0},
		{"invalid-subset", 2048, 10, 11},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, e := hugetlbSysfsPoolBytes(tc.page, tc.nr, tc.surplus); e == nil {
				t.Fatal("invalid hstate capacity accepted")
			}
		})
	}
}

func TestHugeTLBSysfsObservedIsNotFinalSurplusPermission(t *testing.T) {
	id := Identity{CgroupDevice: 7, CgroupInode: 8}
	l := Limits{HugePools: []HugePool{{PageSizeKB: 2048, Pages: 10}}}
	e := HugeArrayPoolsEvidence{ProtocolVersion: 1, PolicySHA256: "abababababababababababababababababababababababababababababababab", CgroupDevice: 7, CgroupInode: 8, PostgresGID: 1000, Pools: []HugeArrayHstateEvidence{{PageSizeKB: 2048, MaxBytes: 20 << 20, ReservedMaxBytes: 20 << 20, PoolPages: 10, SurplusPages: 2, FreePages: 5, ReservedPages: 3}}}
	if err := e.validateObserved(id); err != nil {
		t.Fatal(err)
	}
	if err := e.validateFor(id, l); err == nil {
		t.Fatal("transient surplus cannot satisfy final original bound")
	}
	e.Pools[0].FreePages = 11
	if err := e.validateObserved(id); err == nil {
		t.Fatal("surplus double-count allowed impossible free count")
	}
	e.Pools[0].FreePages = 5
	e.Pools[0].SurplusPages = 11
	if err := e.validateObserved(id); err == nil {
		t.Fatal("surplus subset exceeds total")
	}
	e.Pools[0].SurplusPages = 0
	if err := e.validateFor(id, l); err != nil {
		t.Fatal(err)
	}
	e.Pools[0].ReservedPages = control.Uint64(6)
	if err := e.validateObserved(id); err == nil {
		t.Fatal("unfunded reservation accepted")
	}
}
