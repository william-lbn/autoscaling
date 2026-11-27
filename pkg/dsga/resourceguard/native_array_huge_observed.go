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
		page := uint64(a.PageSizeKB) * 1024
		if page == 0 || uint64(a.PageSizeKB) > math.MaxUint64/1024 || i > 0 && a.PageSizeKB <= e.Pools[i-1].PageSizeKB || a.MaxBytes == math.MaxUint64 || a.ReservedMaxBytes == math.MaxUint64 || a.CurrentBytes > a.MaxBytes || a.ReservedCurrentBytes > a.ReservedMaxBytes || uint64(a.CurrentBytes)%page != 0 || uint64(a.ReservedCurrentBytes)%page != 0 || a.FreePages > a.PoolPages+a.SurplusPages || a.PoolPages > math.MaxUint64-a.SurplusPages || a.ReservedPages > a.FreePages {
			return fmt.Errorf("original HugeTLB actual counters inconsistent")
		}
	}
	return nil
}
