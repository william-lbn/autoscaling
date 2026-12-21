//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"reflect"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

const (
	physicalPool2M     = "/sys/kernel/mm/hugepages/hugepages-2048kB/nr_hugepages"
	physicalMax2M      = "/sys/fs/cgroup/neon-postgres/hugetlb.2MB.max"
	physicalReserved2M = "/sys/fs/cgroup/neon-postgres/hugetlb.2MB.rsvd.max"
)

// 仅模拟三项内核文件。写入值和后续实读分别可控，不连接任何真实控制器。
type physicalQuotaFixture struct {
	q      hugeQuotaPhysical
	e      Evidence
	writes []string
}

func newPhysicalQuotaFixture(t *testing.T, grow bool) *physicalQuotaFixture {
	t.Helper()
	id := Identity{VMUID: "vm-one", ComputeInstanceID: "compute-one", GuestBootID: "12345678-1234-1234-1234-123456789abc", CgroupDevice: 2, CgroupInode: 100, SystemCgroupDevice: 2, SystemCgroupInode: 101}
	limits := func(n control.Uint64) Limits {
		return Limits{MemoryMaxBytes: 64 << 20, PidsMaxTasks: 64, AddressSpaceMaxBytes: 256 << 20, SystemMemoryMaxBytes: 8 << 20, OutsideUpperBytes: 32 << 20, HugePools: []HugePool{{PageSizeKB: 2048, Pages: n}, {PageSizeKB: 1048576}}}
	}
	old, target := limits(4), limits(11)
	if !grow {
		old, target = target, old
	}
	i, err := hugeQuotaPhysicalIndex(old, target)
	if err != nil || i != 0 {
		t.Fatal("fixture limits", err)
	}
	n := old.HugePools[0].Pages
	policy := physicalDigest([]byte("fixture-policy"))
	m := HugeArrayMigrationEvidence{ProtocolVersion: 1, Admitted: 3, Returned: 3}
	f := &physicalQuotaFixture{e: Evidence{
		ProtocolVersion: 1, Identity: id, MemoryMaxBytes: old.MemoryMaxBytes, MemoryCurrentBytes: 8 << 20,
		GuestMemTotalBytes: 256 << 20, HugePools: append([]HugePool(nil), old.HugePools...), WholePoolUpperBytes: n << 21, HugeOvercommitDisabled: true, CgroupPopulated: true,
		TaskLimit:    &TaskLimitEvidence{MaxTasks: 64, CurrentTasks: 2},
		AddressSpace: &AddressSpaceEvidence{Processes: 1, MaxHardBytes: 256 << 20, MaxVirtualBytes: 16 << 20, Irreversible: true},
		System:       &SystemEvidence{Scope: SystemChargedScope, MemoryMaxBytes: 8 << 20, PID1Member: true, ProcessCount: 1},
		HugeArrayPools: &HugeArrayPoolsEvidence{ProtocolVersion: 1, PolicySHA256: policy, CgroupDevice: id.CgroupDevice, CgroupInode: id.CgroupInode, PostgresGID: 77, Pools: []HugeArrayHstateEvidence{
			// 两个 current 各自满足 4 页，不允许把包含已分配页的预约重复相加。
			{PageSizeKB: 2048, PoolPages: n, FreePages: n - 2, ReservedPages: 1, MaxBytes: n << 21, ReservedMaxBytes: n << 21, CurrentBytes: 2 << 21, ReservedCurrentBytes: 3 << 21, Migration: m},
			{PageSizeKB: 1048576, Migration: m},
		}},
	}}
	f.q = hugeQuotaPhysical{id: id, old: old, target: target, index: i, policy: policy, gid: 77, sample: func() (Evidence, error) { return f.e, nil }}
	h := &f.e.HugeArrayPools.Pools[0]
	f.q.io.read = func(path string, limit bool) (uint64, error) {
		if limit != (path != physicalPool2M) {
			t.Fatal("wrong limit reader", path)
		}
		switch path {
		case physicalPool2M:
			return uint64(h.PoolPages), nil
		case physicalMax2M:
			return uint64(h.MaxBytes), nil
		case physicalReserved2M:
			return uint64(h.ReservedMaxBytes), nil
		}
		t.Fatal("unexpected read", path)
		return 0, ErrUnknown
	}
	f.q.io.write = func(path string, value uint64) error {
		f.writes = append(f.writes, path)
		v := control.Uint64(value)
		switch path {
		case physicalPool2M:
			h.PoolPages, h.FreePages = v, v-2
			f.e.HugePools[0].Pages, f.e.WholePoolUpperBytes = v, v<<21
		case physicalMax2M:
			h.MaxBytes = v
		case physicalReserved2M:
			h.ReservedMaxBytes = v
		default:
			t.Fatal("unexpected write", path)
		}
		return nil
	}
	return f
}

func TestHugeQuotaPhysicalOrderedAndReadBack(t *testing.T) {
	ctx := context.Background()
	for _, grow := range []bool{true, false} {
		f := newPhysicalQuotaFixture(t, grow)
		want := []string{physicalPool2M, physicalMax2M, physicalReserved2M}
		if !grow {
			want = []string{physicalMax2M, physicalReserved2M, physicalPool2M}
		}
		if !errors.Is(f.q.move(ctx, 1), ErrUnknown) || len(f.writes) != 0 {
			t.Fatal("skipped first step")
		}
		for step := 0; step < 2; step++ {
			current, err := f.q.observe(false)
			if err != nil || current.Step != step {
				t.Fatal(grow, step, current, err)
			}
			if step == 1 {
				h := current.Actual.HugeArrayPools.Pools[0]
				if h.PoolPages != 11 || h.MaxBytes != 4<<21 || h.ReservedMaxBytes != 4<<21 {
					t.Fatal("forged middle observation", h)
				}
			}
			if err = f.q.move(ctx, step); err != nil {
				t.Fatal(grow, step, err)
			}
			count := len(f.writes)
			if err = f.q.move(ctx, step); err != nil || len(f.writes) != count {
				t.Fatal("replayed exact post-state", err)
			}
		}
		final, err := f.q.observe(false)
		if err != nil || final.Step != 2 || final.Actual.matchesLimits(f.q.id, f.q.target) != nil || !errors.Is(f.q.move(ctx, 0), ErrUnknown) || !reflect.DeepEqual(f.writes, want) {
			t.Fatal("final state or order", grow, err, f.writes)
		}
	}
}

func TestHugeQuotaPhysicalRefusesPartialAndAmbiguousWrites(t *testing.T) {
	ctx := context.Background()
	for _, grow := range []bool{true, false} {
		f := newPhysicalQuotaFixture(t, grow)
		if grow {
			if err := f.q.move(ctx, 0); err != nil {
				t.Fatal(err)
			}
		}
		step := len(f.writes)
		put := f.q.io.write
		lost := errors.New("reply lost")
		f.q.io.write = func(path string, value uint64) error {
			if err := put(path, value); err != nil {
				return err
			}
			return lost
		}
		if err := f.q.move(ctx, step); !errors.Is(err, ErrUnknown) || !errors.Is(err, lost) {
			t.Fatal(err)
		}
		if _, err := f.q.observe(false); !errors.Is(err, ErrUnknown) {
			t.Fatal("half accepted")
		}
		if !errors.Is(f.q.move(ctx, step), ErrUnknown) || len(f.writes) != step+1 {
			t.Fatal("replayed half", f.writes)
		}
	}
	for _, actual := range []uint64{4, 6} {
		f := newPhysicalQuotaFixture(t, true)
		put := f.q.io.write
		f.q.io.write = func(path string, _ uint64) error { return put(path, actual) }
		if !errors.Is(f.q.move(ctx, 0), ErrUnknown) || len(f.writes) != 1 {
			t.Fatal("sysfs short growth ignored", actual)
		}
		if actual == 6 && (!errors.Is(f.q.move(ctx, 0), ErrUnknown) || len(f.writes) != 1) {
			t.Fatal("partial pool replayed")
		}
	}
	f := newPhysicalQuotaFixture(t, false)
	cancelled, cancel := context.WithCancel(ctx)
	defer cancel()
	put := f.q.io.write
	f.q.io.write = func(path string, value uint64) error { cancel(); return put(path, value) }
	if !errors.Is(f.q.move(cancelled, 0), ErrUnknown) || !reflect.DeepEqual(f.writes, []string{physicalMax2M}) {
		t.Fatal("continued after cancellation", f.writes)
	}
}

func TestHugeQuotaPhysicalRequiresEveryDimension(t *testing.T) {
	for name, change := range map[string]func(*Evidence, *HugeArrayHstateEvidence){
		"identity": func(e *Evidence, _ *HugeArrayHstateEvidence) { e.Identity.CgroupInode++ },
		"policy": func(e *Evidence, _ *HugeArrayHstateEvidence) {
			e.HugeArrayPools.PolicySHA256 = physicalDigest([]byte("other"))
		},
		"gid":          func(e *Evidence, _ *HugeArrayHstateEvidence) { e.HugeArrayPools.PostgresGID++ },
		"normal":       func(e *Evidence, _ *HugeArrayHstateEvidence) { e.MemoryMaxBytes++ },
		"tasks":        func(e *Evidence, _ *HugeArrayHstateEvidence) { e.TaskLimit.MaxTasks++ },
		"address":      func(e *Evidence, _ *HugeArrayHstateEvidence) { e.AddressSpace.Irreversible = false },
		"placement":    func(e *Evidence, _ *HugeArrayHstateEvidence) { e.System.RootUserspaceCount = 1 },
		"overcommit":   func(e *Evidence, _ *HugeArrayHstateEvidence) { e.HugeOvercommitDisabled = false },
		"other-hstate": func(e *Evidence, _ *HugeArrayHstateEvidence) { e.HugeArrayPools.Pools[1].MaxBytes = 1 << 30 },
		"missing-abi": func(e *Evidence, _ *HugeArrayHstateEvidence) {
			e.HugeArrayPools.Pools[1].Migration = HugeArrayMigrationEvidence{}
		},
		"size":            func(e *Evidence, _ *HugeArrayHstateEvidence) { e.WholePoolUpperBytes++ },
		"inflight":        func(_ *Evidence, h *HugeArrayHstateEvidence) { h.Migration.Admitted++; h.Migration.Inflight = 1 },
		"outside":         func(_ *Evidence, h *HugeArrayHstateEvidence) { h.Migration.OutsidePool = 1 },
		"surplus":         func(_ *Evidence, h *HugeArrayHstateEvidence) { h.SurplusPages = 1 },
		"reserved-floor":  func(_ *Evidence, h *HugeArrayHstateEvidence) { h.ReservedPages = 3 },
		"charge":          func(_ *Evidence, h *HugeArrayHstateEvidence) { h.CurrentBytes = 5 << 21 },
		"reserved-charge": func(_ *Evidence, h *HugeArrayHstateEvidence) { h.ReservedCurrentBytes = 5 << 21 },
		"reverse-half":    func(_ *Evidence, h *HugeArrayHstateEvidence) { h.ReservedMaxBytes = 4 << 21 },
		"wrong-order": func(e *Evidence, h *HugeArrayHstateEvidence) {
			h.PoolPages, h.FreePages = 4, 2
			e.HugePools[0].Pages, e.WholePoolUpperBytes = 4, 4<<21
		},
	} {
		t.Run(name, func(t *testing.T) {
			f := newPhysicalQuotaFixture(t, false)
			change(&f.e, &f.e.HugeArrayPools.Pools[0])
			if !errors.Is(f.q.move(context.Background(), 0), ErrUnknown) || len(f.writes) != 0 {
				t.Fatal("invalid source wrote", f.writes)
			}
		})
	}
}

func TestHugeQuotaPhysicalFixedGeometryAndBinding(t *testing.T) {
	for _, change := range []func(*Limits){
		func(l *Limits) { l.HugePools[0].Pages = 4 },
		func(l *Limits) { l.HugePools[0].Pages = 0 },
		func(l *Limits) { l.HugePools[0].PageSizeKB = 4096 },
		func(l *Limits) { l.HugePools[1].Pages = 1 },
		func(l *Limits) { l.HugePools = l.HugePools[:1] },
		func(l *Limits) { l.MemoryMaxBytes++ },
		func(l *Limits) { l.PidsMaxTasks++ },
		func(l *Limits) { l.AddressSpaceMaxBytes += 64 << 10 },
		func(l *Limits) { l.SystemMemoryMaxBytes++ },
		func(l *Limits) { l.OutsideUpperBytes++ },
	} {
		q := newPhysicalQuotaFixture(t, true).q
		change(&q.target)
		if _, err := hugeQuotaPhysicalIndex(q.old, q.target); !errors.Is(err, ErrUnknown) {
			t.Fatal("geometry changed", q.target)
		}
	}
	// 新进程不能从调用方给出的限额自行创建可信绑定。
	q := newPhysicalQuotaFixture(t, true).q
	k := &linuxKernel{config: Config{ExecutionModel: TrustedControllerExecutionModel}}
	if _, err := k.hugeQuotaRead(q.id, q.old, q.target); !errors.Is(err, ErrUnknown) {
		t.Fatal("accepted unbound kernel")
	}
	if err := k.hugeQuotaBind(nil, nil, q.old, q.target, 0); !errors.Is(err, ErrUnknown) {
		t.Fatal("accepted missing locked state")
	}
	if _, found := hugeArrayCgroups.Load(k); found {
		t.Fatal("published unauthenticated binding")
	}
}

// 重启时只能接受原 WAL 已经到达的步骤，或当前步骤丢失回执后的精确后态。
func TestHugeQuotaPhysicalRestoreOnlyJournalProgress(t *testing.T) {
	for _, grow := range []bool{true, false} {
		f := newPhysicalQuotaFixture(t, grow)
		for step := 0; step <= 2; step++ {
			actual := guestPagePoolObservation{ProtocolVersion: 1, Scope: "original-guest-page-pool-facts-v1", Identity: f.q.id, NormalMemoryExcludesHugeTLB: true}
			for _, v := range f.e.HugeArrayPools.Pools {
				actual.Pools = append(actual.Pools, guestPagePoolHstateObservation{PageSizeKB: v.PageSizeKB, Pages: v.PoolPages, FreePages: v.FreePages, ReservedPages: v.ReservedPages})
			}
			n := len(f.writes)
			for count := -1; count <= 5; count++ {
				want := step == 0 && (count == 0 || count == 1) || step == 1 && (count == 1 || count == 2) || step == 2 && count >= 2 && count <= 4
				err := f.q.confirmBinding(actual, count)
				if (err == nil) != want || err != nil && !errors.Is(err, ErrUnknown) {
					t.Fatal("unexpected restore", grow, step, count, err)
				}
			}
			actual.Pools[0].Pages++
			if !errors.Is(f.q.confirmBinding(actual, step), ErrUnknown) || len(f.writes) != n {
				t.Fatal("restore trusted a different pool or wrote")
			}
			if step < 2 {
				if err := f.q.move(context.Background(), step); err != nil {
					t.Fatal(err)
				}
			}
		}
	}
}
