//go:build linux

package hostbacking

import (
	"context"
	"errors"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"os"
	"testing"
)

func TestHostKernelUnitsAndUnknownNeverBecomeZero(t *testing.T) {
	for _, raw := range []string{"-1", "+1", "01", "18446744073709551616", ""} {
		_, err := hostUint([]byte(raw))
		require.Error(t, err)
	}
	v, err := hostLimit([]byte("max\n"))
	require.NoError(t, err)
	require.True(t, v.Unlimited)
	require.Zero(t, v.Bytes)
	v, err = hostLimit([]byte("0\n"))
	require.NoError(t, err)
	require.False(t, v.Unlimited)
	require.Zero(t, v.Bytes)
	n, err := hugeControlName(2 << 20)
	require.NoError(t, err)
	require.Equal(t, "hugetlb.2MB", n)
	n, err = hugeControlName(1 << 30)
	require.NoError(t, err)
	require.Equal(t, "hugetlb.1GB", n)
	_, err = parseHostStatistics([]byte("anon 1\nanon 2\n"))
	require.Error(t, err)
}
func TestHostKernelMountFlagsRemainObservationOnly(t *testing.T) {
	dev := unix.Mkdev(0, 29)
	flag, err := hostMountAccounting([]byte("1 0 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup rw,memory_hugetlb_accounting\n"), dev)
	require.NoError(t, err)
	require.True(t, flag)
	flag, err = hostMountAccounting([]byte("1 0 0:29 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"), dev)
	require.NoError(t, err)
	require.False(t, flag)
	_, err = hostMountAccounting([]byte("1 0 0:30 / /sys/fs/cgroup rw - cgroup2 cgroup rw\n"), dev)
	require.Error(t, err)
}
func TestHostKernelReadRejectsNonCgroupFSBeforeAnyInference(t *testing.T) {
	dir, err := os.Open(t.TempDir())
	require.NoError(t, err)
	defer dir.Close()
	var st unix.Stat_t
	require.NoError(t, unix.Fstat(int(dir.Fd()), &st))
	v, err := ObserveKernel(context.Background(), func(check func(int, uint64, uint64, uint32, uint64) error) error {
		return check(int(dir.Fd()), uint64(st.Dev), st.Ino, 1, 1)
	})
	require.Nil(t, v)
	require.True(t, errors.Is(err, ErrKernelFactsUnknown))
}
func TestHostKernelNativeAllHstateCensusIsReadOnly(t *testing.T) {
	pools, err := hostPools()
	require.NoError(t, err)
	require.NotEmpty(t, pools)
	for _, p := range pools {
		require.LessOrEqual(t, p.FreePages, p.TotalPages)
		require.LessOrEqual(t, p.SurplusPages, p.TotalPages)
		_, err := hugeControlName(p.PageSizeBytes)
		require.NoError(t, err)
	}
	t.Logf("actual Host hstates=%+v; raw sysfs observation only; no Node/charge/QEMU qualification", pools)
}
