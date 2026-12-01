package resourceguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

const hugeArrayRPCScope = "original-four-array-hugetlb-rpc-v2"

type hugeArrayRPCAdmission struct {
	PolicySHA256 string                  `json:"policy_sha256"`
	Identity     Identity                `json:"identity"`
	PostgresGID  uint32                  `json:"postgres_gid"`
	Bytes        control.Uint64          `json:"bytes"`
	Before       HugeArrayHstateEvidence `json:"before"`
}

func (a *hugeArrayRPCAdmission) UnmarshalJSON(raw []byte) error {
	type plain hugeArrayRPCAdmission
	var p plain
	if err := control.UnmarshalObject(raw, &p); err != nil {
		return err
	}
	*a = hugeArrayRPCAdmission(p)
	return nil
}

func hugeArrayHeadroom(h HugeArrayHstateEvidence) (uint64, error) {
	if h.PageSizeKB == 0 || uint64(h.PageSizeKB) > math.MaxUint64/1024 {
		return 0, fmt.Errorf("original HugeTLB page size is invalid")
	}
	page := uint64(h.PageSizeKB) * 1024
	pool, err := hugetlbSysfsPoolBytes(uint64(h.PageSizeKB), uint64(h.PoolPages), uint64(h.SurplusPages))
	if err != nil || h.SurplusPages != 0 || pool != uint64(h.MaxBytes) || h.ReservedMaxBytes != h.MaxBytes ||
		h.CurrentBytes > h.MaxBytes || h.ReservedCurrentBytes > h.ReservedMaxBytes || uint64(h.CurrentBytes)%page != 0 ||
		uint64(h.ReservedCurrentBytes)%page != 0 {
		return 0, fmt.Errorf("original HugeTLB pool and cgroup limits differ")
	}
	usedOrReserved, err := hugetlbSysfsUsedReservedPages(uint64(h.PoolPages), uint64(h.SurplusPages), uint64(h.FreePages), uint64(h.ReservedPages))
	if err != nil {
		return 0, err
	}
	// Pool reserved is a subset of free. Current and reserved.current are separate
	// constraints and can cover the same pages. Take the tightest individual bound.
	return min((uint64(h.PoolPages)-usedOrReserved)*page, uint64(h.MaxBytes-h.CurrentBytes), uint64(h.ReservedMaxBytes-h.ReservedCurrentBytes)), nil
}

func (a hugeArrayRPCAdmission) validate(bytes, page uint64) error {
	if !physicalDigestValid(a.PolicySHA256) || a.Identity.Validate() != nil || a.PostgresGID == 0 || bytes == 0 ||
		a.Bytes != control.Uint64(bytes) || page == 0 || bytes%page != 0 || uint64(a.Before.PageSizeKB) > math.MaxUint64/1024 ||
		uint64(a.Before.PageSizeKB)*1024 != page {
		return fmt.Errorf("original HugeTLB RPC placement or range differs")
	}
	available, err := hugeArrayHeadroom(a.Before)
	if err != nil {
		return err
	}
	if bytes > available {
		return fmt.Errorf("original HugeTLB RPC span exceeds incremental pool or cgroup capacity")
	}
	return nil
}

func (a hugeArrayRPCAdmission) observe(after HugeArrayHstateEvidence) error {
	if after.PageSizeKB != a.Before.PageSizeKB || after.PoolPages != a.Before.PoolPages || after.MaxBytes != a.Before.MaxBytes ||
		after.ReservedMaxBytes != a.Before.ReservedMaxBytes {
		return fmt.Errorf("original HugeTLB hard bounds changed during the RPC")
	}
	_, err := hugeArrayHeadroom(after)
	return err
}

func hugeArrayRPCField(raw []byte, name string, required bool) bool {
	var fields map[string]json.RawMessage
	if json.Unmarshal(raw, &fields) != nil {
		return false
	}
	field, present := fields[name]
	return present == required && (!present || !bytes.Equal(bytes.TrimSpace(field), []byte("null")))
}
