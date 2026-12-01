package resourceguard

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
)

// PG cgroup及整Guest池是同一原预算的不同实际事实；current/reserved不相加，
// 池used+reserved原下限由nr/free/resv单独算。此证据从不授予Host或VM拔内存。
type HugeArrayHstateEvidence struct {
	PageSizeKB           control.Uint64             `json:"page_size_kb"`
	MaxBytes             control.Uint64             `json:"max_bytes"`
	CurrentBytes         control.Uint64             `json:"current_bytes"`
	ReservedMaxBytes     control.Uint64             `json:"reserved_max_bytes"`
	ReservedCurrentBytes control.Uint64             `json:"reserved_current_bytes"`
	PoolPages            control.Uint64             `json:"pool_pages"`
	FreePages            control.Uint64             `json:"free_pages"`
	ReservedPages        control.Uint64             `json:"reserved_pages"`
	SurplusPages         control.Uint64             `json:"surplus_pages"`
	Migration            HugeArrayMigrationEvidence `json:"migration,omitempty,omitzero"`
}

func (v *HugeArrayHstateEvidence) UnmarshalJSON(raw []byte) error {
	type plain HugeArrayHstateEvidence
	var p plain
	if e := control.UnmarshalObject(raw, &p); e != nil {
		return e
	}
	if !hugeArrayRPCField(raw, "migration", p.Migration.ProtocolVersion != 0) {
		return fmt.Errorf("original HugeTLB kernel migration evidence is explicitly invalid")
	}
	*v = HugeArrayHstateEvidence(p)
	return nil
}

type HugeArrayPoolsEvidence struct {
	ProtocolVersion uint32                    `json:"protocol_version"`
	PolicySHA256    string                    `json:"policy_sha256"`
	CgroupDevice    control.Uint64            `json:"cgroup_device"`
	CgroupInode     control.Uint64            `json:"cgroup_inode"`
	PostgresGID     uint32                    `json:"postgres_gid"`
	Pools           []HugeArrayHstateEvidence `json:"pools"`
}

func (v *HugeArrayPoolsEvidence) UnmarshalJSON(raw []byte) error {
	type plain HugeArrayPoolsEvidence
	var p plain
	if e := control.UnmarshalObject(raw, &p); e != nil {
		return e
	}
	*v = HugeArrayPoolsEvidence(p)
	return nil
}
func (e HugeArrayPoolsEvidence) validateFor(id Identity, l Limits) error {
	if e.ProtocolVersion != 1 || !physicalDigestValid(e.PolicySHA256) || e.CgroupDevice != id.CgroupDevice || e.CgroupInode != id.CgroupInode || e.PostgresGID == 0 || len(e.Pools) != len(l.HugePools) {
		return fmt.Errorf("original HugeTLB pool/cgroup source incomplete")
	}
	for i, p := range l.HugePools {
		a := e.Pools[i]
		page := uint64(p.PageSizeKB) * 1024
		if page == 0 || uint64(p.Pages) > math.MaxUint64/page {
			return fmt.Errorf("HugeTLB target overflow")
		}
		cap := control.Uint64(uint64(p.Pages) * page)
		if a.Migration.ProtocolVersion != 0 && a.validateMigrationPool() != nil {
			return fmt.Errorf("original HugeTLB migration pool readback invalid")
		}
		if a.PageSizeKB != p.PageSizeKB || a.MaxBytes != cap || a.ReservedMaxBytes != cap || a.CurrentBytes > cap || a.ReservedCurrentBytes > cap || a.CurrentBytes%control.Uint64(page) != 0 || a.ReservedCurrentBytes%control.Uint64(page) != 0 || a.PoolPages != p.Pages || a.SurplusPages != 0 || a.FreePages > a.PoolPages || a.ReservedPages > a.FreePages {
			return fmt.Errorf("actual HugeTLB constraints/pool differ")
		}
	}
	return nil
}

// omitempty只保旧字节；出现显式null必须拒绝，不能将未知改为无此资源域。
func validateHugeArrayEvidencePresence(raw []byte, p *HugeArrayPoolsEvidence) error {
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(raw, &fields); e != nil {
		return e
	}
	if value, ok := fields["huge_array_pools"]; ok && string(value) == "null" || p == nil && fields["huge_array_pools"] != nil {
		return fmt.Errorf("explicit HugeTLB evidence cannot be null")
	}
	return nil
}
