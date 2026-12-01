package resourceguard

import (
	"fmt"
	"strconv"
	"strings"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// Readback of the kernel's persistent-pool allocator under hugetlb_lock.
// No state in this record grants a Host or whole-VM release.
type HugeArrayMigrationEvidence struct {
	ProtocolVersion uint32         `json:"protocol_version"`
	Overcommit      control.Uint64 `json:"overcommit"`
	Admitted        control.Uint64 `json:"admitted"`
	Blocked         control.Uint64 `json:"blocked"`
	Inflight        control.Uint64 `json:"inflight"`
	Returned        control.Uint64 `json:"returned"`
	OutsidePool     control.Uint64 `json:"outside_pool"`
	Anomalies       control.Uint64 `json:"anomalies"`
}

func (v *HugeArrayMigrationEvidence) UnmarshalJSON(raw []byte) error {
	type plain HugeArrayMigrationEvidence
	var p plain
	if err := control.UnmarshalObject(raw, &p); err != nil {
		return err
	}
	*v = HugeArrayMigrationEvidence(p)
	return nil
}

func decodeHugeMigrationPool(raw string, h *HugeArrayHstateEvidence) error {
	fields := strings.Split(raw, " ")
	if len(fields) != 12 || fields[0] != "1" {
		return fmt.Errorf("original HugeTLB kernel migration ABI unknown")
	}
	var values [11]control.Uint64
	for i := range values {
		value, err := strconv.ParseUint(fields[i+1], 10, 64)
		if err != nil || strconv.FormatUint(value, 10) != fields[i+1] {
			return fmt.Errorf("original HugeTLB kernel migration value is invalid")
		}
		values[i] = control.Uint64(value)
	}
	h.PoolPages, h.FreePages, h.ReservedPages, h.SurplusPages = values[0], values[1], values[2], values[3]
	h.Migration = HugeArrayMigrationEvidence{ProtocolVersion: 1, Overcommit: values[4], Admitted: values[5],
		Blocked: values[6], Inflight: values[7], Returned: values[8], OutsidePool: values[9], Anomalies: values[10]}
	return h.validateMigrationPool()
}

func (h HugeArrayHstateEvidence) validateMigrationPool() error {
	v := h.Migration
	if v.ProtocolVersion != 1 || v.Overcommit != 0 || h.SurplusPages != 0 || v.OutsidePool != 0 || v.Anomalies != 0 ||
		h.FreePages > h.PoolPages || h.ReservedPages > h.FreePages ||
		v.Returned > v.Admitted || v.Admitted-v.Returned != v.Inflight ||
		v.Inflight > h.PoolPages-h.FreePages {
		return fmt.Errorf("original HugeTLB kernel has unbounded or unaccounted migration")
	}
	return nil
}
