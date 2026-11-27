//go:build linux

package hostbacking

import (
	"errors"
	"fmt"
	"io"
	"math"
	"math/bits"
	"os"
	"slices"
	"strconv"
	"strings"
	"sync"

	"golang.org/x/sys/unix"
)

const requiredSeals = unix.F_SEAL_GROW | unix.F_SEAL_SHRINK | unix.F_SEAL_SEAL
const hugetlbfsMagic = 0x958458f6

// Backing生命周期从原Start前延续到原唯一Wait后。Close只关闭本对象拥有的
// 两个FD，不操作全局nr_hugepages，不声称Node/Pod额度因此已经退回。
type Backing struct {
	mu                           sync.Mutex
	geometry                     Geometry
	base, virtio                 *os.File
	baseIdentity, virtioIdentity FileIdentity
}

func Create(g Geometry) (*Backing, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	b := &Backing{geometry: g}
	var err error
	b.base, b.baseIdentity, err = createHugeFile("neon-dsga-host-base", g.BaseBytes, g.PageSizeBytes, true)
	if err != nil {
		return nil, err
	}
	b.virtio, b.virtioIdentity, err = createHugeFile("neon-dsga-host-virtio", g.MaximumBytes-g.BaseBytes, g.PageSizeBytes, false)
	if err != nil {
		_ = b.Close()
		return nil, err
	}
	return b, nil
}
func createHugeFile(name string, size, page uint64, preallocate bool) (*os.File, FileIdentity, error) {
	var none FileIdentity
	if size == 0 || size > math.MaxInt64 || page < 4096 || page&(page-1) != 0 || size%page != 0 {
		return nil, none, fmt.Errorf("exact original hugetlb file geometry required")
	}
	flags := unix.MFD_CLOEXEC | unix.MFD_ALLOW_SEALING | unix.MFD_HUGETLB | (bits.TrailingZeros64(page) << unix.MFD_HUGE_SHIFT)
	fd, err := unix.MemfdCreate(name, flags)
	if err != nil {
		return nil, none, fmt.Errorf("create original hugetlb memfd: %w", err)
	}
	file := os.NewFile(uintptr(fd), name)
	fail := func(err error) (*os.File, FileIdentity, error) { _ = file.Close(); return nil, none, err }
	if err = unix.Ftruncate(fd, int64(size)); err != nil {
		return fail(err)
	}
	if _, err = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, requiredSeals); err != nil {
		return fail(err)
	}
	// base必须在QEMU前真正取得物理页；virtio整最大包由原Node/Pod承诺，
	// reserve=on映射及device prealloc负责每次Grow，不把稀疏st_blocks当最大驻留。
	if preallocate {
		if err = unix.Fallocate(fd, 0, 0, int64(size)); err != nil {
			return fail(fmt.Errorf("allocate original base hugetlb supply: %w", err))
		}
	}
	fact, err := inspectFile(fd, size, page)
	if err != nil {
		return fail(err)
	}
	if preallocate && fact.AllocatedBytes != size {
		return fail(fmt.Errorf("original base physical hugetlb allocation incomplete"))
	}
	return file, fact, nil
}
func inspectFile(fd int, size, page uint64) (FileIdentity, error) {
	var out FileIdentity
	var st unix.Stat_t
	var fs unix.Statfs_t
	if err := unix.Fstat(fd, &st); err != nil {
		return out, err
	}
	if err := unix.Fstatfs(fd, &fs); err != nil {
		return out, err
	}
	seals, err := unix.FcntlInt(uintptr(fd), unix.F_GET_SEALS, 0)
	if err != nil || st.Mode&unix.S_IFMT != unix.S_IFREG || st.Dev == 0 || st.Ino == 0 || st.Size <= 0 || uint64(st.Size) != size || st.Blocks < 0 || st.Blocks > math.MaxInt64/512 || uint64(st.Blocks)*512 > size || fs.Type != hugetlbfsMagic || fs.Bsize <= 0 || uint64(fs.Bsize) != page || seals != requiredSeals {
		return out, fmt.Errorf("original sealed hugetlb inode/size/hstate is unknown or changed")
	}
	return FileIdentity{Device: uint64(st.Dev), Inode: st.Ino, SizeBytes: size, AllocatedBytes: uint64(st.Blocks) * 512, PageSizeBytes: page, Seals: uint32(seals)}, nil
}
func (b *Backing) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()
	var err error
	if b.base != nil {
		err = errors.Join(err, b.base.Close())
		b.base = nil
	}
	if b.virtio != nil {
		err = errors.Join(err, b.virtio.Close())
		b.virtio = nil
	}
	return err
}

// ExtraFiles供原exec.Cmd继承。不得在原Wait前Close/替换；固定从调用者已有FD
// 数量确定编号，最终命令参数必须用同两个编号生成，不能接受HTTP自报fd/path。
func (b *Backing) ExtraFiles(existing int) ([]*os.File, []string, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if existing < 0 || existing > 1020 || b.base == nil || b.virtio == nil {
		return nil, nil, fmt.Errorf("original live hugetlb backing required")
	}
	args, err := b.geometry.Arguments(3+existing, 4+existing)
	if err != nil {
		return nil, nil, err
	}
	return []*os.File{b.base, b.virtio}, args, nil
}
func readBounded(path string, maximum int64) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	raw, err := io.ReadAll(io.LimitReader(file, maximum+1))
	if err != nil {
		return nil, err
	}
	if int64(len(raw)) > maximum {
		return nil, fmt.Errorf("original process observation exceeds bound")
	}
	return raw, nil
}

// Observe必须由原Runner的pidfd/procFD存活窗口调用者提供withOriginal；本包
// 不发现/选择PID。前后同原进程以及固定dev/inode+原映射都成立才返回事实。
func (b *Backing) Observe(withOriginal func(func(int, uint64) error) error, existing int) (*Observation, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	if withOriginal == nil || b.base == nil || b.virtio == nil || existing < 0 || existing > 1020 {
		return nil, fmt.Errorf("original live QEMU/backing identity required")
	}
	result := &Observation{ProtocolVersion: 1, Scope: "original-qemu-fixed-hugetlb-backing-v1", Geometry: b.geometry}
	err := withOriginal(func(pid int, start uint64) error {
		if pid <= 0 || start == 0 {
			return fmt.Errorf("original QEMU process identity unavailable")
		}
		facts := []*FileIdentity{&result.BaseFile, &result.VirtioFile}
		expected := []FileIdentity{b.baseIdentity, b.virtioIdentity}
		for i, number := range []int{3 + existing, 4 + existing} {
			// /proc/PID/fd/N是内核magic-link，必须在原pidfd窗口内读取再fstat；
			// 不接受调用方路径、不扫描FD或宿主目录，dev/inode从原创建FD固定。
			file, err := os.Open(fmt.Sprintf("/proc/%d/fd/%d", pid, number))
			if err != nil {
				return err
			}
			fact, err := inspectFile(int(file.Fd()), expected[i].SizeBytes, b.geometry.PageSizeBytes)
			closeErr := file.Close()
			if err != nil || closeErr != nil {
				return errors.Join(err, closeErr)
			}
			if fact.Device != expected[i].Device || fact.Inode != expected[i].Inode || fact.Seals != expected[i].Seals {
				return fmt.Errorf("QEMU descriptor changed original huge inode")
			}
			*facts[i] = fact
		}
		raw, err := readBounded(fmt.Sprintf("/proc/%d/smaps", pid), 8<<20)
		if err != nil {
			return err
		}
		result.BaseMapping, err = inspectMappings(raw, result.BaseFile)
		if err != nil {
			return err
		}
		result.VirtioMapping, err = inspectMappings(raw, result.VirtioFile)
		if err != nil {
			return err
		}
		if result.BaseFile.AllocatedBytes != b.geometry.BaseBytes || result.BaseMapping.ResidentHugetlbBytes != b.geometry.BaseBytes {
			return fmt.Errorf("base huge physical mapping is incomplete")
		}
		result.QEMUPID, result.QEMUStartTicks = pid, start
		return nil
	})
	if err != nil {
		return nil, err
	}
	return result, nil
}

type mappingPart struct {
	offset, end     uint64
	page            uint64
	shared, hugetlb bool
	huge, rss       uint64
	seen            map[string]bool
}

func exactKB(fields []string) (uint64, error) {
	if len(fields) != 3 || fields[2] != "kB" || strings.HasPrefix(fields[1], "+") || strings.HasPrefix(fields[1], "-") {
		return 0, fmt.Errorf("invalid original smaps byte count")
	}
	value, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil || value > math.MaxUint64/1024 {
		return 0, fmt.Errorf("smaps byte count overflows")
	}
	return value * 1024, nil
}
func inspectMappings(raw []byte, file FileIdentity) (Mapping, error) {
	return inspectMappingsForAddress(raw, file, 0)
}
func inspectMappingsForAddress(raw []byte, file FileIdentity, expectedAddress uint64) (Mapping, error) {
	var result Mapping
	if len(raw) == 0 || len(raw) > 8<<20 || file.Device == 0 || file.Inode == 0 || file.SizeBytes == 0 || file.PageSizeBytes == 0 {
		return result, fmt.Errorf("complete bounded original smaps/inode required")
	}
	parts := []mappingPart{}
	var current *mappingPart
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		if strings.Contains(fields[0], "-") {
			current = nil
			if len(fields) < 5 {
				return result, fmt.Errorf("invalid original smaps header")
			}
			var start, end, offset, major, minor, inode uint64
			addresses := strings.Split(fields[0], "-")
			dev := strings.Split(fields[3], ":")
			if len(addresses) != 2 || len(dev) != 2 {
				return result, fmt.Errorf("invalid original smaps address/device")
			}
			values := []*uint64{&start, &end, &offset, &major, &minor, &inode}
			stringsToParse := []string{addresses[0], addresses[1], fields[2], dev[0], dev[1], fields[4]}
			for i, s := range stringsToParse {
				base := 16
				if i == 5 {
					base = 10
				}
				v, err := strconv.ParseUint(s, base, 64)
				if err != nil {
					return result, err
				}
				*values[i] = v
			}
			if major != uint64(unix.Major(file.Device)) || minor != uint64(unix.Minor(file.Device)) || inode != file.Inode {
				continue
			}
			if len(parts) >= 64 || end <= start || offset > file.SizeBytes || end-start > file.SizeBytes-offset || fields[1] != "rw-s" {
				return result, fmt.Errorf("original huge VMA is aliased, excessive or not shared read-write")
			}
			if expectedAddress != 0 && (offset > ^uint64(0)-expectedAddress || start != expectedAddress+offset) {
				return result, fmt.Errorf("actual RAMBlock HVA differs from original file VMA")
			}
			parts = append(parts, mappingPart{offset: offset, end: offset + (end - start), seen: map[string]bool{}})
			current = &parts[len(parts)-1]
			continue
		}
		if current == nil {
			continue
		}
		switch fields[0] {
		case "KernelPageSize:", "Rss:", "Shared_Hugetlb:", "Private_Hugetlb:":
			if current.seen[fields[0]] {
				return result, fmt.Errorf("duplicate original smaps metric")
			}
			current.seen[fields[0]] = true
			value, err := exactKB(fields)
			if err != nil {
				return result, err
			}
			switch fields[0] {
			case "KernelPageSize:":
				current.page = value
			case "Rss:":
				current.rss = value
			default:
				if value > math.MaxUint64-current.huge {
					return result, fmt.Errorf("smaps huge sum overflows")
				}
				current.huge += value
			}
		case "VmFlags:":
			if current.seen[fields[0]] {
				return result, fmt.Errorf("duplicate original smaps flags")
			}
			current.seen[fields[0]] = true
			current.shared = slices.Contains(fields[1:], "sh")
			current.hugetlb = slices.Contains(fields[1:], "ht")
		}
	}
	slices.SortFunc(parts, func(a, b mappingPart) int {
		if a.offset < b.offset {
			return -1
		}
		if a.offset > b.offset {
			return 1
		}
		return 0
	})
	var cursor uint64
	for _, part := range parts {
		for _, required := range []string{"KernelPageSize:", "Rss:", "Shared_Hugetlb:", "Private_Hugetlb:", "VmFlags:"} {
			if !part.seen[required] {
				return result, fmt.Errorf("original smaps huge fact is unknown")
			}
		}
		if part.offset != cursor || part.page != file.PageSizeBytes || !part.shared || !part.hugetlb || part.huge > part.end-part.offset || part.huge%file.PageSizeBytes != 0 || part.rss > part.end-part.offset {
			return result, fmt.Errorf("original huge VMA coverage/hstate differs")
		}
		cursor = part.end
		result.ResidentHugetlbBytes += part.huge
		result.RSSBytes += part.rss
	}
	if cursor != file.SizeBytes {
		return result, fmt.Errorf("original huge file is not fully mapped by QEMU")
	}
	result.MappedBytes = cursor
	return result, nil
}
