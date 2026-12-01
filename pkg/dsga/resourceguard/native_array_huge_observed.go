package resourceguard

import (
	"fmt"
	"math"
)

func (e HugeArrayPoolsEvidence) validateObserved(id Identity) error {
	if e.ProtocolVersion != 1 || !physicalDigestValid(e.PolicySHA256) || e.CgroupDevice != id.CgroupDevice || e.CgroupInode != id.CgroupInode || e.PostgresGID == 0 || len(e.Pools) == 0 || len(e.Pools) > 32 {
		return fmt.Errorf("original HugeTLB observed source incomplete")
	}
	for i, a := range e.Pools {
		if a.Migration.ProtocolVersion != 0 && a.validateMigrationPool() != nil {
			return fmt.Errorf("original HugeTLB migration pool readback invalid")
		}
		page := uint64(a.PageSizeKB) * 1024
		_, poolErr := hugetlbSysfsUsedReservedPages(uint64(a.PoolPages), uint64(a.SurplusPages), uint64(a.FreePages), uint64(a.ReservedPages))
		if poolErr != nil || page == 0 || uint64(a.PageSizeKB) > math.MaxUint64/1024 || i > 0 && a.PageSizeKB <= e.Pools[i-1].PageSizeKB || a.MaxBytes == math.MaxUint64 || a.ReservedMaxBytes == math.MaxUint64 || a.CurrentBytes > a.MaxBytes || a.ReservedCurrentBytes > a.ReservedMaxBytes || uint64(a.CurrentBytes)%page != 0 || uint64(a.ReservedCurrentBytes)%page != 0 {
			return fmt.Errorf("original HugeTLB actual counters inconsistent")
		}
	}
	return nil
}
