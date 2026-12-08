//go:build linux

package resourceguard

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

// 真实kernel IO组件，不构造生产Source工厂/Root许可。默认Host单测不运行。
// 开始写之前同时核专用只读boot marker、独立PID1父进程及原固定Guest内核。
func TestNativeArrayProviderGuestCgroupRealKernel(t *testing.T) {
	cmd, err := os.ReadFile("/proc/cmdline")
	if err != nil || !strings.Contains(string(cmd), "dsga_provider_cgroup_probe=1") {
		t.Skip("requires explicitly booted isolated kernel component Guest")
	}
	require.Equal(t, 1, os.Getppid())
	require.Equal(t, 0, os.Getuid())
	release, err := kernelText("/proc/sys/kernel/osrelease")
	require.NoError(t, err)
	require.Equal(t, "6.12.26-william-normal-split-metadata-v1-c67181104ec1", release)
	require.NoError(t, unix.Mount("sysfs", "/sys", "sysfs", 0, ""))
	require.NoError(t, os.MkdirAll("/sys/fs/cgroup", 0755))
	require.NoError(t, unix.Mount("none", "/sys/fs/cgroup", "cgroup2", 0, ""))
	require.NoError(t, hugeArraySetController("/sys/fs/cgroup"))
	require.NoError(t, os.Mkdir(pgCgroup, 0755))
	require.NoError(t, os.Mkdir(arrayPopulateCgroup, 0755))
	// Both the ordinary split and HugeTLB providers share this PG domain.
	// The child must inherit its parent's limits without a separate ledger.
	_, err = os.Stat(arrayPopulateCgroup + "/hugetlb.2MB.max")
	require.ErrorIs(t, err, os.ErrNotExist)
	controls, err := kernelText(pgCgroup + "/cgroup.subtree_control")
	require.NoError(t, err)
	require.False(t, containsWord(controls, "hugetlb"))
	require.NoError(t, writeNumber(arrayPopulateCgroup+"/cgroup.procs", uint64(os.Getpid())))
	const page = uint64(2 << 20)
	pools, err := allPools()
	require.NoError(t, err)
	found := false
	for i := range pools {
		if pools[i].PageSizeKB == 2048 {
			pools[i].Pages = 16
			found = true
		} else {
			pools[i].Pages = 0
		}
	}
	require.True(t, found)
	limits := Limits{MemoryMaxBytes: 32 << 20, OutsideUpperBytes: 16 << 20, HugePools: pools}
	require.NoError(t, limits.Validate())
	require.NoError(t, writeNumber("/proc/sys/vm/hugetlb_shm_group", 1000))
	require.NoError(t, hugeArrayWriteBounds(limits, hugeArrayBoundIO{readNumber, writeNumber}))
	var st unix.Stat_t
	require.NoError(t, unix.Stat(pgCgroup, &st))
	id := Identity{CgroupDevice: control.Uint64(st.Dev), CgroupInode: control.Uint64(st.Ino)}
	source := nativeBirthSourceBinding{PolicySHA256: strings.Repeat("ab", 32), Policy: nativeBirthPolicy{ArrayProvider: hugeArrayPolicyFixture()}}
	observe := func(phase string) *HugeArrayPoolsEvidence {
		e, err := hugeArrayReadOriginal(source, id, limits)
		require.NoError(t, err)
		b, err := json.Marshal(struct {
			Scope string                  `json:"scope"`
			Phase string                  `json:"phase"`
			Facts *HugeArrayPoolsEvidence `json:"facts"`
		}{"kernel-io-component-no-original-Source-permit", phase, e})
		require.NoError(t, err)
		fmt.Printf("GUEST_CGROUP_EVIDENCE %s\n", b)
		return e
	}
	selected := func(e *HugeArrayPoolsEvidence) HugeArrayHstateEvidence {
		for _, p := range e.Pools {
			if p.PageSizeKB == 2048 {
				return p
			}
		}
		t.Fatal("2MB actual hstate absent")
		return HugeArrayHstateEvidence{}
	}
	initial := selected(observe("boot"))
	require.Equal(t, control.Uint64(16), initial.PoolPages)
	require.Equal(t, control.Uint64(16), initial.FreePages)
	require.Zero(t, initial.ReservedPages)
	require.Zero(t, initial.CurrentBytes)
	require.Zero(t, initial.ReservedCurrentBytes)
	target := limits
	target.HugePools = append([]HugePool(nil), limits.HugePools...)
	for i := range target.HugePools {
		if target.HugePools[i].PageSizeKB == 2048 {
			target.HugePools[i].Pages = 1
		}
	}
	makeFile := func() *os.File {
		fd, e := unix.MemfdCreate("dsga-cgroup-component", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING|unix.MFD_HUGETLB|(21<<26))
		require.NoError(t, e)
		f := os.NewFile(uintptr(fd), "original-huge-component")
		require.NoError(t, unix.Ftruncate(fd, int64(4*page)))
		_, e = unix.FcntlInt(f.Fd(), unix.F_ADD_SEALS, unix.F_SEAL_GROW|unix.F_SEAL_SHRINK)
		require.NoError(t, e)
		return f
	}
	// 特意不加NORESERVE，证明预约非零而allocated/current仍零时也不能降低max。
	reserved := makeFile()
	mapping, err := unix.Mmap(int(reserved.Fd()), 0, int(4*page), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED)
	require.NoError(t, err)
	promise := selected(observe("reserved-unallocated"))
	require.Zero(t, promise.CurrentBytes)
	require.GreaterOrEqual(t, uint64(promise.ReservedCurrentBytes), 4*page)
	require.GreaterOrEqual(t, uint64(promise.ReservedPages), uint64(4))
	require.Error(t, hugeArrayWriteBounds(target, hugeArrayBoundIO{readNumber, writeNumber}))
	current, err := readNumber(pgCgroup+"/hugetlb.2MB.max", true)
	require.NoError(t, err)
	require.Equal(t, 16*page, current)
	require.NoError(t, unix.Munmap(mapping))
	require.NoError(t, reserved.Close())
	for i := 0; i < 100; i++ {
		actual := selected(observe("reservation-retiring"))
		if actual.ReservedCurrentBytes == 0 && actual.ReservedPages == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	actual := selected(observe("reservation-retired"))
	require.Zero(t, actual.ReservedCurrentBytes)
	require.Zero(t, actual.ReservedPages)
	file := makeFile()
	mapping, err = unix.Mmap(int(file.Fd()), 0, int(4*page), unix.PROT_READ|unix.PROT_WRITE, unix.MAP_SHARED|unix.MAP_NORESERVE)
	require.NoError(t, err)
	noreserve := selected(observe("noreserve-unallocated"))
	require.Zero(t, noreserve.CurrentBytes)
	require.Zero(t, noreserve.ReservedCurrentBytes)
	require.Zero(t, noreserve.ReservedPages)
	require.NoError(t, unix.Fallocate(int(file.Fd()), 0, 0, int64(4*page)))
	for offset := 0; offset < len(mapping); offset += int(page) {
		mapping[offset] = 0x6a
	}
	allocated := selected(observe("allocated-and-touched"))
	require.Equal(t, control.Uint64(4*page), allocated.CurrentBytes)
	require.Equal(t, control.Uint64(12), allocated.FreePages)
	require.Error(t, hugeArrayWriteBounds(target, hugeArrayBoundIO{readNumber, writeNumber}))
	require.NoError(t, unix.Fallocate(int(file.Fd()), unix.FALLOC_FL_PUNCH_HOLE|unix.FALLOC_FL_KEEP_SIZE, 0, int64(4*page)))
	require.NoError(t, unix.Munmap(mapping))
	require.NoError(t, file.Close())
	for i := 0; i < 100; i++ {
		actual = selected(observe("allocated-retiring"))
		if actual.CurrentBytes == 0 && actual.ReservedCurrentBytes == 0 && actual.FreePages == 16 && actual.ReservedPages == 0 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	actual = selected(observe("retired"))
	require.Zero(t, actual.CurrentBytes)
	require.Zero(t, actual.ReservedCurrentBytes)
	require.Equal(t, control.Uint64(16), actual.FreePages)
	require.Zero(t, actual.ReservedPages)
	// cgroup限额可单独降低，但整Guest池仍16：不能把此步骤当VM/Host释放证明。
	require.NoError(t, hugeArrayWriteBounds(target, hugeArrayBoundIO{readNumber, writeNumber}))
	nr, err := readNumber(filepath.Join(poolDirectory(2048), "nr_hugepages"), false)
	require.NoError(t, err)
	require.Equal(t, uint64(16), nr)
	require.NoError(t, hugeArrayWriteBounds(limits, hugeArrayBoundIO{readNumber, writeNumber}))
	observe("bounds-restored-original-pool-retained")
	fmt.Println("GUEST_CGROUP_RESULT " + strconv.Quote("PASS: actual original IO, reservation/allocated floors, NORESERVE, file allocation/hole and entire pool return; Source=false normal=false Host=false"))
}
