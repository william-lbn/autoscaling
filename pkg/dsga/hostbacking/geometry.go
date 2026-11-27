// Package hostbacking只处理原Runner继承的独立Host hugetlb文件，不处理Guest
// PostgreSQL页池或授权。实际Runner必须先核原Node/Pod最大持有和平台资格。
package hostbacking

import (
	"fmt"
	"math"
)

type Geometry struct {
	PageSizeBytes    uint64 `json:"page_size_bytes"`
	BaseBytes        uint64 `json:"base_bytes"`
	MaximumBytes     uint64 `json:"maximum_bytes"`
	VirtioBlockBytes uint64 `json:"virtio_block_bytes"`
}

func (g Geometry) Validate() error {
	if g.PageSizeBytes < 4096 || g.PageSizeBytes > math.MaxInt64 || g.PageSizeBytes&(g.PageSizeBytes-1) != 0 || g.BaseBytes == 0 || g.MaximumBytes <= g.BaseBytes || g.MaximumBytes > math.MaxInt64 || g.VirtioBlockBytes == 0 || g.VirtioBlockBytes&(g.VirtioBlockBytes-1) != 0 || g.PageSizeBytes > g.VirtioBlockBytes || g.VirtioBlockBytes%g.PageSizeBytes != 0 || g.BaseBytes%g.VirtioBlockBytes != 0 || (g.MaximumBytes-g.BaseBytes)%g.VirtioBlockBytes != 0 {
		return fmt.Errorf("unsupported original hugetlb/base/virtio-mem geometry")
	}
	return nil
}

// QEMU8.1.5拒绝virtio-mem的backend prealloc=on；必须在device上prealloc。
// base独立预分配；两个backend reserve=on/share=on，不存在normal fallback。
// 此纯函数不创建FD，也不认证实际QEMU ABI或已经映射。
func (g Geometry) Arguments(baseFD, virtioFD int) ([]string, error) {
	if err := g.Validate(); err != nil {
		return nil, err
	}
	if baseFD < 3 || virtioFD < 3 || baseFD > 1024 || virtioFD > 1024 || baseFD == virtioFD {
		return nil, fmt.Errorf("distinct inherited original hugetlb descriptors required")
	}
	const mib = uint64(1 << 20)
	if g.BaseBytes%mib != 0 || g.MaximumBytes%mib != 0 || g.VirtioBlockBytes%mib != 0 {
		return nil, fmt.Errorf("QEMU memory geometry must be exact MiB")
	}
	return []string{"-m", fmt.Sprintf("size=%dM,slots=1,maxmem=%dM", g.BaseBytes/mib, g.MaximumBytes/mib),
		"-object", fmt.Sprintf("memory-backend-file,id=dsga-host-base,size=%dM,mem-path=/proc/self/fd/%d,share=on,reserve=on,prealloc=on", g.BaseBytes/mib, baseFD),
		"-machine", "memory-backend=dsga-host-base",
		"-object", fmt.Sprintf("memory-backend-file,id=vmem0,size=%dM,mem-path=/proc/self/fd/%d,share=on,reserve=on,prealloc=off", (g.MaximumBytes-g.BaseBytes)/mib, virtioFD),
		"-device", fmt.Sprintf("virtio-mem-pci,id=vm0,memdev=vmem0,node=0,block-size=%dM,requested-size=0,prealloc=on,unplugged-inaccessible=on", g.VirtioBlockBytes/mib)}, nil
}

type FileIdentity struct {
	Device         uint64 `json:"device"`
	Inode          uint64 `json:"inode"`
	SizeBytes      uint64 `json:"size_bytes"`
	AllocatedBytes uint64 `json:"allocated_bytes"`
	PageSizeBytes  uint64 `json:"page_size_bytes"`
	Seals          uint32 `json:"seals"`
}
type Mapping struct {
	MappedBytes          uint64 `json:"mapped_bytes"`
	ResidentHugetlbBytes uint64 `json:"resident_hugetlb_bytes"`
	RSSBytes             uint64 `json:"rss_bytes"`
}
type Observation struct {
	ProtocolVersion uint32       `json:"protocol_version"`
	Scope           string       `json:"scope"`
	QEMUPID         int          `json:"qemu_pid"`
	QEMUStartTicks  uint64       `json:"qemu_start_ticks"`
	Geometry        Geometry     `json:"geometry"`
	BaseFile        FileIdentity `json:"base_file"`
	VirtioFile      FileIdentity `json:"virtio_file"`
	BaseMapping     Mapping      `json:"base_mapping"`
	VirtioMapping   Mapping      `json:"virtio_mapping"`
}
