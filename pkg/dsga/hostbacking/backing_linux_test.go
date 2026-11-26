//go:build linux

package hostbacking

import (
	"fmt"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"os"
	"strings"
	"testing"
)

func TestHostBackingGeometryDoesNotApproximatePageOrVirtioBlock(t *testing.T) {
	original := Geometry{PageSizeBytes: 2 << 20, BaseBytes: 256 << 20, MaximumBytes: 8 << 30, VirtioBlockBytes: 8 << 20}
	for _, mode := range []string{"valid", "nonpower", "page-larger-than-block", "base-unaligned", "virtio-unaligned", "max-overflow", "empty", "bad-fd"} {
		t.Run(mode, func(t *testing.T) {
			g := original
			fd := 3
			switch mode {
			case "nonpower":
				g.PageSizeBytes = 3 << 20
			case "page-larger-than-block":
				g.PageSizeBytes = 1 << 30
			case "base-unaligned":
				g.BaseBytes++
			case "virtio-unaligned":
				g.MaximumBytes++
			case "max-overflow":
				g.MaximumBytes = ^uint64(0)
			case "empty":
				g.MaximumBytes = g.BaseBytes
			case "bad-fd":
				fd = 4
			}
			args, err := g.Arguments(fd, 4)
			if mode == "valid" {
				require.NoError(t, err)
				text := strings.Join(args, " ")
				require.Contains(t, text, "memory-backend-file,id=dsga-host-base")
				require.Contains(t, text, "mem-path=/proc/self/fd/3,share=on,reserve=on,prealloc=on")
				require.Contains(t, text, "mem-path=/proc/self/fd/4,share=on,reserve=on,prealloc=off")
				require.Contains(t, text, "requested-size=0,prealloc=on,unplugged-inaccessible=on")
				require.NotContains(t, text, "memory-backend-ram")
			} else {
				require.Error(t, err)
			}
		})
	}
}
func hugeSMAP(file FileIdentity) string {
	return fmt.Sprintf("10000000-10200000 rw-s 00000000 %02x:%02x %d /memfd:original (deleted)\nKernelPageSize:     2048 kB\nRss:                   0 kB\nShared_Hugetlb:         0 kB\nPrivate_Hugetlb:     2048 kB\nVmFlags: rd wr sh mr mw me ms ht sd\n", unix.Major(file.Device), unix.Minor(file.Device), file.Inode)
}
func TestHostBackingSmapsRequiresOriginalInodeFullHugeSharedMapping(t *testing.T) {
	file := FileIdentity{Device: unix.Mkdev(0, 17), Inode: 95, SizeBytes: 2 << 20, PageSizeBytes: 2 << 20}
	for _, mode := range []string{"valid", "ordinary-page", "no-hugetlb", "private", "changed-inode", "partial", "duplicate", "unknown", "resident-overflow", "unaligned-resident"} {
		t.Run(mode, func(t *testing.T) {
			text := hugeSMAP(file)
			switch mode {
			case "ordinary-page":
				text = strings.Replace(text, "2048 kB", "4 kB", 1)
			case "no-hugetlb":
				text = strings.Replace(text, " ms ht sd", " ms sd", 1)
			case "private":
				text = strings.Replace(text, "rw-s", "rw-p", 1)
			case "changed-inode":
				text = strings.Replace(text, " 95 /memfd", " 96 /memfd", 1)
			case "partial":
				text = strings.Replace(text, "10200000", "10100000", 1)
			case "duplicate":
				text += hugeSMAP(file)
			case "unknown":
				text = strings.Replace(text, "Private_Hugetlb:     2048 kB\n", "", 1)
			case "resident-overflow":
				text = strings.Replace(text, "Private_Hugetlb:     2048 kB", "Private_Hugetlb:     4096 kB", 1)
			case "unaligned-resident":
				text = strings.Replace(text, "Private_Hugetlb:     2048 kB", "Private_Hugetlb:        4 kB", 1)
			}
			result, err := inspectMappings([]byte(text), file)
			if mode == "valid" {
				require.NoError(t, err)
				require.EqualValues(t, 2<<20, result.MappedBytes)
				require.EqualValues(t, 2<<20, result.ResidentHugetlbBytes)
				require.Zero(t, result.RSSBytes, "hugetlb物理驻留不从普通Rss冒充")
			} else {
				require.Error(t, err)
			}
		})
	}
}
func TestHostBackingNativeRegularMemfdCannotImpersonateHugetlb(t *testing.T) {
	fd, err := unix.MemfdCreate("owned-host-backing-negative", unix.MFD_CLOEXEC|unix.MFD_ALLOW_SEALING)
	require.NoError(t, err)
	defer unix.Close(fd)
	require.NoError(t, unix.Ftruncate(fd, 2<<20))
	_, err = unix.FcntlInt(uintptr(fd), unix.F_ADD_SEALS, requiredSeals)
	require.NoError(t, err)
	_, err = inspectFile(fd, 2<<20, 2<<20)
	require.Error(t, err)
	err = unix.Ftruncate(fd, 4<<20)
	require.Error(t, err, "真实原FD的size seal必须阻止变更")
}
func TestHostBackingNativeNoSupplyNeverFallsBack(t *testing.T) {
	for _, name := range []string{"nr_hugepages", "free_hugepages", "resv_hugepages", "surplus_hugepages", "nr_overcommit_hugepages"} {
		raw, err := os.ReadFile("/sys/kernel/mm/hugepages/hugepages-2048kB/" + name)
		if err != nil || strings.TrimSpace(string(raw)) != "0" {
			t.Skip("不占用共享Host现有或surplus供给；零供给来源未确认，正向物理资格由228隔离资源完成")
		}
	}
	g := Geometry{PageSizeBytes: 2 << 20, BaseBytes: 8 << 20, MaximumBytes: 16 << 20, VirtioBlockBytes: 8 << 20}
	backing, err := Create(g)
	t.Logf("actual native hugetlb availability failure: %v", err)
	if backing != nil {
		defer backing.Close()
	}
	require.Error(t, err)
	require.Nil(t, backing, "缺权限/供给必须失败，不分配普通RAM冒充hugetlb")
}
