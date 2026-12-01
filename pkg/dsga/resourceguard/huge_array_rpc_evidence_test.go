package resourceguard

import (
	"encoding/json"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

func TestHugeArrayRPCAdmissionUsesIncrementAndSeparateConstraints(t *testing.T) {
	const page = 2 << 20
	before := HugeArrayHstateEvidence{PageSizeKB: 2048, MaxBytes: 10 * page, CurrentBytes: 7 * page,
		ReservedMaxBytes: 10 * page, ReservedCurrentBytes: 8 * page, PoolPages: 10, FreePages: 4, ReservedPages: 2}
	if headroom, err := hugeArrayHeadroom(before); err != nil || headroom != 2*page {
		t.Fatalf("independent quota or pool headroom lost: %d %v", headroom, err)
	}
	admission := hugeArrayRPCAdmission{PolicySHA256: strings.Repeat("a", 64),
		Identity:    Identity{VMUID: "vm", ComputeInstanceID: "compute", GuestBootID: "12345678-1234-1234-1234-123456789abc", CgroupDevice: 1, CgroupInode: 2},
		PostgresGID: 70, Bytes: 2 * page, Before: before}
	if err := admission.validate(2*page, page); err != nil {
		t.Fatal(err)
	}
	admission.Bytes = 3 * page
	if err := admission.validate(3*page, page); err == nil {
		t.Fatal("admitted range using pages already reserved")
	}
	admission.Bytes = 2 * page
	for _, mutate := range []func(*HugeArrayHstateEvidence){
		func(h *HugeArrayHstateEvidence) { h.ReservedPages++ },
		func(h *HugeArrayHstateEvidence) { h.CurrentBytes += 2 * page },
		func(h *HugeArrayHstateEvidence) { h.ReservedCurrentBytes += page },
		func(h *HugeArrayHstateEvidence) { h.FreePages = 1 },
		func(h *HugeArrayHstateEvidence) { h.SurplusPages = 1 },
	} {
		candidate := admission
		mutate(&candidate.Before)
		if err := candidate.validate(2*page, page); err == nil {
			t.Fatalf("admitted invalid or unavailable pool: %+v", candidate.Before)
		}
	}
	after := before
	after.CurrentBytes += 2 * page
	after.FreePages -= 2
	if admission.observe(after) != nil {
		t.Fatal("valid post-state lost")
	}
	after.PoolPages--
	if admission.observe(after) == nil {
		t.Fatal("completed after the original pool changed")
	}
}

func TestHugeArrayRPCEnvelopeDoesNotAlterNormalV1(t *testing.T) {
	for _, scenario := range []struct {
		wire     string
		required bool
		valid    bool
	}{
		{`{}`, false, true}, {`{}`, true, false},
		{`{"state":null}`, false, false}, {`{"state":null}`, true, false},
		{`{"state":{}}`, false, false}, {`{"state":{}}`, true, true},
	} {
		if hugeArrayRPCField([]byte(scenario.wire), "state", scenario.required) != scenario.valid {
			t.Fatalf("unexpected envelope validation for %+v", scenario)
		}
	}
	a := hugeArrayRPCAdmission{Bytes: control.Uint64(8192)}
	raw, err := json.Marshal(a)
	if err != nil || !strings.Contains(string(raw), `"bytes":"8192"`) {
		t.Fatalf("original exact integer evidence lost: %s %v", raw, err)
	}
}
