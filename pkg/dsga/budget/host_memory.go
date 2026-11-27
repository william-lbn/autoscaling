package budget

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
)

// HostMemoryVector仅为Managed单hstate VM的物理预算向量。普通Pod的多hstate由
// 原Node模型另保全量；这里不创建allocator，不证明Host实际页面或任何释放资格。
type HostMemoryVector struct {
	NormalBytes       control.Uint64
	HugePageSizeBytes control.Uint64
	HugeBytes         control.Uint64
}

func (v HostMemoryVector) TotalBytes() (control.Uint64, error) {
	if v.NormalBytes == 0 || v.NormalBytes > math.MaxInt64 || v.HugeBytes == 0 || v.HugePageSizeBytes == 0 ||
		v.HugePageSizeBytes > math.MaxInt64 || v.HugePageSizeBytes&(v.HugePageSizeBytes-1) != 0 ||
		v.HugeBytes%v.HugePageSizeBytes != 0 || v.HugeBytes > control.Uint64(math.MaxInt64)-v.NormalBytes {
		return 0, fmt.Errorf("Host physical memory vector is incomplete, inexact or overflows")
	}
	return v.NormalBytes + v.HugeBytes, nil
}

func (h HostReservation) MemoryVector() (HostMemoryVector, error) {
	if h.ProtocolVersion != 3 || h.HostMemoryAccountingVersion != 1 {
		return HostMemoryVector{}, fmt.Errorf("explicit Host reservation3 memory accounting1 required")
	}
	vector := HostMemoryVector{NormalBytes: h.HostNormalReservedMemoryBytes, HugePageSizeBytes: h.HostHugePageSizeBytes, HugeBytes: h.HostHugeReservedMemoryBytes}
	total, err := vector.TotalBytes()
	if err != nil || total != h.ReservedMemoryBytes {
		return HostMemoryVector{}, fmt.Errorf("Host total differs from its independent normal/huge components")
	}
	return vector, nil
}

func (h HostReservation) validHostMemoryEnvelope(p Prepared) bool {
	if h.ProtocolVersion == 1 || h.ProtocolVersion == 2 {
		return h.HostMemoryAccountingVersion == 0 && h.HostNormalReservedMemoryBytes == 0 &&
			h.HostHugePageSizeBytes == 0 && h.HostHugeReservedMemoryBytes == 0
	}
	vector, err := h.MemoryVector()
	// 全VM最大huge包必须覆盖原before和目标，normal完整另持有；不会将normal
	// 改写为Guest目标，也不会把huge再次当普通memory向Node扣减。
	return err == nil && p.VMBeforeMemoryBytes > 0 && vector.HugeBytes >= max(p.VMBeforeMemoryBytes, p.Request.TargetVMMemoryBytes) &&
		vector.NormalBytes >= h.HostOverheadBytes
}

var hostMemoryWireFields = []string{"host_memory_accounting_version", "host_normal_reserved_memory_bytes", "host_huge_page_size_bytes", "host_huge_reserved_memory_bytes"}

func validateHostMemoryWire(raw []byte, version uint32) error {
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	for _, name := range hostMemoryWireFields {
		_, present := fields[name]
		if version == 3 && !present || version != 3 && present {
			return fmt.Errorf("Host memory wire field/version mismatch: %s", name)
		}
	}
	return nil
}
