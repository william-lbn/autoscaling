package hostbacking

import (
	"encoding/hex"
	"fmt"
	"math"
)

// max的未知/无限语义不能投影成0字节；这只是内核事实，不是Node预算。
type KernelLimit struct {
	Unlimited bool   `json:"unlimited"`
	Bytes     uint64 `json:"bytes"`
}
type KernelHugePool struct {
	PageSizeBytes uint64 `json:"page_size_bytes"`
	// sysfs nr_hugepages是总数，已经包含surplus，与sysctl持久目标不同。
	TotalPages              uint64      `json:"total_pages"`
	FreePages               uint64      `json:"free_pages"`
	ReservedPages           uint64      `json:"reserved_pages"`
	SurplusPages            uint64      `json:"surplus_pages"`
	OvercommitPages         uint64      `json:"overcommit_pages"`
	Maximum                 KernelLimit `json:"maximum"`
	CurrentBytes            uint64      `json:"current_bytes"`
	ReservationMaximum      KernelLimit `json:"reservation_maximum"`
	ReservationCurrentBytes uint64      `json:"reservation_current_bytes"`
}

const KernelFactsScope = "original-host-cgroup-all-hstate-readback-v1"

type KernelFacts struct {
	ProtocolVersion               uint32            `json:"protocol_version"`
	Scope                         string            `json:"scope"`
	Qualified                     bool              `json:"qualified"`
	ObservedBootTimeNS            uint64            `json:"observed_boot_time_ns"`
	QEMUPID                       uint32            `json:"qemu_pid"`
	QEMUStartTicks                uint64            `json:"qemu_start_ticks"`
	CgroupDevice                  uint64            `json:"cgroup_device"`
	CgroupInode                   uint64            `json:"cgroup_inode"`
	KernelRelease                 string            `json:"kernel_release"`
	MountInfoSHA256               string            `json:"mount_info_sha256"`
	MemoryHugetlbAccountingOption bool              `json:"memory_hugetlb_accounting_option"`
	MemoryMaximum                 KernelLimit       `json:"memory_maximum"`
	MemoryHigh                    KernelLimit       `json:"memory_high"`
	MemoryCurrentBytes            uint64            `json:"memory_current_bytes"`
	SwapMaximum                   KernelLimit       `json:"swap_maximum"`
	SwapCurrentBytes              uint64            `json:"swap_current_bytes"`
	MemoryStatistics              map[string]uint64 `json:"memory_statistics"`
	Pools                         []KernelHugePool  `json:"pools"`
}

func (v KernelLimit) valid() bool { return (!v.Unlimited || v.Bytes == 0) && v.Bytes <= math.MaxInt64 }
func (v KernelFacts) Validate() error {
	digest, err := hex.DecodeString(v.MountInfoSHA256)
	if err != nil || len(digest) != 32 || hex.EncodeToString(digest) != v.MountInfoSHA256 {
		return fmt.Errorf("invalid actual mountinfo digest")
	}
	if v.ProtocolVersion != 1 || v.Scope != KernelFactsScope || v.Qualified || v.ObservedBootTimeNS == 0 || v.QEMUPID == 0 || v.QEMUStartTicks == 0 || v.CgroupDevice == 0 || v.CgroupInode == 0 || v.KernelRelease == "" || len(v.KernelRelease) > 128 || len(v.MountInfoSHA256) != 64 || !v.MemoryMaximum.valid() || !v.MemoryHigh.valid() || !v.SwapMaximum.valid() || len(v.MemoryStatistics) == 0 || len(v.MemoryStatistics) > 256 || len(v.Pools) == 0 || len(v.Pools) > 16 {
		return fmt.Errorf("incomplete non-authorizing original Host kernel facts")
	}
	var previous uint64
	for _, p := range v.Pools {
		if p.PageSizeBytes < 4096 || p.PageSizeBytes&(p.PageSizeBytes-1) != 0 || p.PageSizeBytes <= previous || p.TotalPages > math.MaxInt64/p.PageSizeBytes || p.FreePages > p.TotalPages || p.SurplusPages > p.TotalPages || !p.Maximum.valid() || !p.ReservationMaximum.valid() {
			return fmt.Errorf("inconsistent original all-hstate facts")
		}
		previous = p.PageSizeBytes
	}
	return nil
}
