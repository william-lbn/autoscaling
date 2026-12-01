//go:build linux

package resourceguard

import (
	"errors"
	"testing"
)

func TestHugeArrayQuotaSettlementRetainsDelayedCharges(t *testing.T) {
	const page = 2 << 20
	h := HugeArrayHstateEvidence{PageSizeKB: 2048, MaxBytes: 10 * page, CurrentBytes: 4 * page,
		ReservedMaxBytes: 10 * page, ReservedCurrentBytes: 4 * page, PoolPages: 10, FreePages: 6,
		Migration: HugeArrayMigrationEvidence{ProtocolVersion: 1, Admitted: 2, Returned: 2}}
	if err := checkHugeQuotaReleasedPrefix(h, 4*page); err != nil {
		t.Fatalf("verified retained prefix lost: %v", err)
	}
	for name, change := range map[string]func(*HugeArrayHstateEvidence){
		"delayed-current":     func(h *HugeArrayHstateEvidence) { h.CurrentBytes += page },
		"delayed-reservation": func(h *HugeArrayHstateEvidence) { h.ReservedCurrentBytes += page },
		"reserved-free":       func(h *HugeArrayHstateEvidence) { h.ReservedPages++ },
		"busy-pool":           func(h *HugeArrayHstateEvidence) { h.FreePages-- },
		"migration-inflight":  func(h *HugeArrayHstateEvidence) { h.Migration.Admitted++; h.Migration.Inflight++ },
		"missing-kernel":      func(h *HugeArrayHstateEvidence) { h.Migration = HugeArrayMigrationEvidence{} },
	} {
		t.Run(name, func(t *testing.T) {
			next := h
			change(&next)
			if err := checkHugeQuotaReleasedPrefix(next, 4*page); !errors.Is(err, ErrUnknown) {
				t.Fatalf("retained tail allowed settlement: %v", err)
			}
		})
	}
}
