//go:build linux

package hostbacking

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"math"
	"os"
	"reflect"
	"slices"
	"strconv"
	"strings"
)

var ErrKernelFactsUnknown = errors.New("original Host kernel facts are unconfirmed")

func hostUint(raw []byte) (uint64, error) {
	s := strings.TrimSpace(string(raw))
	v, err := strconv.ParseUint(s, 10, 64)
	if err != nil || strconv.FormatUint(v, 10) != s || v > math.MaxInt64 {
		return 0, fmt.Errorf("noncanonical original kernel counter")
	}
	return v, nil
}
func hostLimit(raw []byte) (KernelLimit, error) {
	if strings.TrimSpace(string(raw)) == "max" {
		return KernelLimit{Unlimited: true}, nil
	}
	v, err := hostUint(raw)
	return KernelLimit{Bytes: v}, err
}
func readHostAt(fd int, name string) ([]byte, error) {
	f, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	// 拒绝把另一fs或单文件bind mount的内容当成原cgroup/sysfs内核文件。
	var parentStat, childStat unix.Stat_t
	var parentFS, childFS unix.Statfs_t
	var parentMount, childMount unix.Statx_t
	if unix.Fstat(fd, &parentStat) != nil || unix.Fstat(f, &childStat) != nil || unix.Fstatfs(fd, &parentFS) != nil || unix.Fstatfs(f, &childFS) != nil || childStat.Mode&unix.S_IFMT != unix.S_IFREG || parentStat.Dev != childStat.Dev || parentFS.Type != childFS.Type || (parentFS.Type != 0x63677270 && parentFS.Type != 0x62656572) ||
		unix.Statx(fd, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &parentMount) != nil || unix.Statx(f, "", unix.AT_EMPTY_PATH|unix.AT_SYMLINK_NOFOLLOW, unix.STATX_MNT_ID, &childMount) != nil || parentMount.Mask&unix.STATX_MNT_ID == 0 || childMount.Mask&unix.STATX_MNT_ID == 0 || parentMount.Mnt_id != childMount.Mnt_id {
		unix.Close(f)
		return nil, fmt.Errorf("original kernel file crossed filesystem or mount")
	}
	file := os.NewFile(uintptr(f), name)
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, 32769))
	if err != nil || len(raw) == 0 || len(raw) > 32768 {
		return nil, fmt.Errorf("original kernel file unavailable or excessive")
	}
	return raw, nil
}
func hugeControlName(page uint64) (string, error) {
	if page < 4096 || page&(page-1) != 0 {
		return "", fmt.Errorf("actual huge hstate size required")
	}
	for _, u := range []struct {
		bytes uint64
		name  string
	}{{1 << 30, "GB"}, {1 << 20, "MB"}, {1 << 10, "KB"}} {
		if page%u.bytes == 0 {
			return "hugetlb." + strconv.FormatUint(page/u.bytes, 10) + u.name, nil
		}
	}
	return "", fmt.Errorf("unsupported huge hstate unit")
}
func parseHostStatistics(raw []byte) (map[string]uint64, error) {
	out := map[string]uint64{}
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		fields := strings.Fields(line)
		if len(fields) != 2 || len(out) >= 256 {
			return nil, fmt.Errorf("invalid original memory.stat")
		}
		if _, ok := out[fields[0]]; ok {
			return nil, fmt.Errorf("duplicate original memory.stat")
		}
		v, err := hostUint([]byte(fields[1]))
		if err != nil {
			return nil, err
		}
		out[fields[0]] = v
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("missing original memory.stat")
	}
	return out, nil
}

// fd必须来自原Runner固定作用域；只读真实sysfs，缺hstate不补0。nr已经含surplus。
func hostPools() (out []KernelHugePool, err error) {
	fd, err := unix.Open("/sys/kernel/mm/hugepages", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return nil, err
	}
	root := os.NewFile(uintptr(fd), "original-host-all-hstate")
	defer root.Close()
	var fs unix.Statfs_t
	if err = unix.Fstatfs(fd, &fs); err != nil || fs.Type != 0x62656572 {
		return nil, fmt.Errorf("actual sysfs huge hstates required")
	}
	entries, err := root.ReadDir(17)
	if err != nil && !errors.Is(err, io.EOF) {
		return nil, err
	}
	if len(entries) == 0 || len(entries) > 16 {
		return nil, fmt.Errorf("missing or excessive Host hstates")
	}
	for _, entry := range entries {
		name := entry.Name()
		number := strings.TrimSuffix(strings.TrimPrefix(name, "hugepages-"), "kB")
		kb, e := hostUint([]byte(number))
		if e != nil || "hugepages-"+number+"kB" != name || kb > math.MaxInt64/1024 || kb == 0 {
			return nil, fmt.Errorf("unknown Host hstate entry")
		}
		child, e := unix.Openat(fd, name, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if e != nil {
			return nil, e
		}
		p := KernelHugePool{PageSizeBytes: kb * 1024}
		values := []*uint64{&p.TotalPages, &p.FreePages, &p.ReservedPages, &p.SurplusPages, &p.OvercommitPages}
		for i, key := range []string{"nr_hugepages", "free_hugepages", "resv_hugepages", "surplus_hugepages", "nr_overcommit_hugepages"} {
			raw, r := readHostAt(child, key)
			if r == nil {
				*values[i], r = hostUint(raw)
			}
			if r != nil {
				unix.Close(child)
				return nil, r
			}
		}
		unix.Close(child)
		out = append(out, p)
	}
	slices.SortFunc(out, func(a, b KernelHugePool) int {
		if a.PageSizeBytes < b.PageSizeBytes {
			return -1
		}
		if a.PageSizeBytes > b.PageSizeBytes {
			return 1
		}
		return 0
	})
	return out, nil
}
func hostMountAccounting(raw []byte, device uint64) (bool, error) {
	if len(raw) == 0 || len(raw) > 2<<20 {
		return false, fmt.Errorf("bounded actual mountinfo required")
	}
	wanted := fmt.Sprintf("%d:%d", unix.Major(device), unix.Minor(device))
	found, flag := false, false
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		separator := -1
		for i, s := range fields {
			if s == "-" {
				separator = i
				break
			}
		}
		if separator < 6 || separator+3 >= len(fields) {
			if len(fields) == 0 {
				continue
			}
			return false, fmt.Errorf("malformed actual mountinfo")
		}
		if fields[2] != wanted || fields[separator+1] != "cgroup2" {
			continue
		}
		actual := false
		for _, s := range strings.Split(fields[separator+3], ",") {
			if s == "memory_hugetlb_accounting" {
				actual = true
			}
		}
		if found && actual != flag {
			return false, fmt.Errorf("inconsistent original cgroup superblock flags")
		}
		found, flag = true, actual
	}
	if !found {
		return false, fmt.Errorf("original cgroup superblock missing from mountinfo")
	}
	return flag, nil
}

// ObserveKernel只读原FD及全hstate，并保留unlimited和重叠计费选项。它不推导
// independent资格、Node可归还量或current+rsvd总数，也不写pool/上限/任何WAL。
// withOriginal必须持有原QEMU pidfd和同Runner成员窗口；本包不发现PID/路径。
func ObserveKernel(ctx context.Context, withOriginal func(func(int, uint64, uint64, uint32, uint64) error) error) (*KernelFacts, error) {
	if ctx == nil || withOriginal == nil {
		return nil, ErrKernelFactsUnknown
	}
	facts := &KernelFacts{ProtocolVersion: 1, Scope: KernelFactsScope}
	err := withOriginal(func(fd int, dev, ino uint64, pid uint32, start uint64) error {
		if err := ctx.Err(); err != nil {
			return err
		}
		var st unix.Stat_t
		var fs unix.Statfs_t
		if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || fs.Type != 0x63677270 || st.Mode&unix.S_IFMT != unix.S_IFDIR || uint64(st.Dev) != dev || st.Ino != ino || dev == 0 || ino == 0 || pid == 0 || start == 0 {
			return ErrKernelFactsUnknown
		}
		kind, err := readHostAt(fd, "cgroup.type")
		if err != nil || strings.TrimSpace(string(kind)) != "domain" {
			return fmt.Errorf("complete original cgroup process domain required")
		}
		facts.CgroupDevice, facts.CgroupInode, facts.QEMUPID, facts.QEMUStartTicks = dev, ino, pid, start
		for _, field := range []struct {
			name string
			to   *KernelLimit
		}{{"memory.max", &facts.MemoryMaximum}, {"memory.high", &facts.MemoryHigh}, {"memory.swap.max", &facts.SwapMaximum}} {
			raw, e := readHostAt(fd, field.name)
			if e != nil {
				return e
			}
			*field.to, e = hostLimit(raw)
			if e != nil {
				return e
			}
		}
		for _, field := range []struct {
			name string
			to   *uint64
		}{{"memory.current", &facts.MemoryCurrentBytes}, {"memory.swap.current", &facts.SwapCurrentBytes}} {
			raw, e := readHostAt(fd, field.name)
			if e != nil {
				return e
			}
			*field.to, e = hostUint(raw)
			if e != nil {
				return e
			}
		}
		raw, err := readHostAt(fd, "memory.stat")
		if err != nil {
			return err
		}
		facts.MemoryStatistics, err = parseHostStatistics(raw)
		if err != nil {
			return err
		}
		pools, err := hostPools()
		if err != nil {
			return err
		}
		originalPools := append([]KernelHugePool(nil), pools...)
		for i := range pools {
			p := &pools[i]
			prefix, e := hugeControlName(p.PageSizeBytes)
			if e != nil {
				return e
			}
			for _, field := range []struct {
				suffix string
				to     *KernelLimit
			}{{".max", &p.Maximum}, {".rsvd.max", &p.ReservationMaximum}} {
				raw, e := readHostAt(fd, prefix+field.suffix)
				if e != nil {
					return e
				}
				*field.to, e = hostLimit(raw)
				if e != nil {
					return e
				}
			}
			for _, field := range []struct {
				suffix string
				to     *uint64
			}{{".current", &p.CurrentBytes}, {".rsvd.current", &p.ReservationCurrentBytes}} {
				raw, e := readHostAt(fd, prefix+field.suffix)
				if e != nil {
					return e
				}
				*field.to, e = hostUint(raw)
				if e != nil {
					return e
				}
			}
		}
		mount, err := readBounded("/proc/self/mountinfo", 2<<20)
		if err != nil {
			return err
		}
		facts.MemoryHugetlbAccountingOption, err = hostMountAccounting(mount, dev)
		if err != nil {
			return err
		}
		sum := sha256.Sum256(mount)
		facts.MountInfoSHA256 = hex.EncodeToString(sum[:])
		var uts unix.Utsname
		if err = unix.Uname(&uts); err != nil {
			return err
		}
		facts.KernelRelease = unix.ByteSliceToString(uts.Release[:])
		again, err := hostPools()
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(originalPools, again) {
			return fmt.Errorf("Host all-hstate counters changed during bounded read")
		}
		limits := []struct {
			name string
			want KernelLimit
		}{{"memory.max", facts.MemoryMaximum}, {"memory.high", facts.MemoryHigh}, {"memory.swap.max", facts.SwapMaximum}}
		for _, field := range limits {
			raw, e := readHostAt(fd, field.name)
			if e != nil {
				return e
			}
			v, e := hostLimit(raw)
			if e != nil || v != field.want {
				return fmt.Errorf("original normal limit changed during observation")
			}
		}
		for _, p := range pools {
			prefix, _ := hugeControlName(p.PageSizeBytes)
			for _, field := range []struct {
				suffix string
				want   KernelLimit
			}{{".max", p.Maximum}, {".rsvd.max", p.ReservationMaximum}} {
				raw, e := readHostAt(fd, prefix+field.suffix)
				if e != nil {
					return e
				}
				v, e := hostLimit(raw)
				if e != nil || v != field.want {
					return fmt.Errorf("original huge limit changed during observation")
				}
			}
		}
		mountAfter, err := readBounded("/proc/self/mountinfo", 2<<20)
		if err != nil {
			return err
		}
		flag, e := hostMountAccounting(mountAfter, dev)
		if e != nil || flag != facts.MemoryHugetlbAccountingOption {
			return fmt.Errorf("original cgroup accounting flag changed")
		}
		if err = unix.Fstat(fd, &st); err != nil || uint64(st.Dev) != dev || st.Ino != ino {
			return ErrKernelFactsUnknown
		}
		var clock unix.Timespec
		if err = unix.ClockGettime(unix.CLOCK_BOOTTIME, &clock); err != nil || clock.Sec < 0 || uint64(clock.Sec) > math.MaxUint64/1000000000 || clock.Nsec < 0 || clock.Nsec >= 1000000000 {
			return ErrKernelFactsUnknown
		}
		facts.ObservedBootTimeNS = uint64(clock.Sec)*1000000000 + uint64(clock.Nsec)
		facts.Pools = pools
		return ctx.Err()
	})
	if err != nil {
		return nil, errors.Join(ErrKernelFactsUnknown, err)
	}
	if err = facts.Validate(); err != nil {
		return nil, errors.Join(ErrKernelFactsUnknown, err)
	}
	return facts, nil
}
