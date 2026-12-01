package qualificationissuer

import (
	"encoding/json"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"strings"
	"testing"
)

func TestGuestHugeHostTransitionHoldsIndependentPeaks(t *testing.T) {
	low := resourceguard.Limits{MemoryMaxBytes: 8 << 20, OutsideUpperBytes: 1 << 20, HugePools: []resourceguard.HugePool{{PageSizeKB: 2048, Pages: 1}, {PageSizeKB: 1048576}}}
	high := resourceguard.Limits{MemoryMaxBytes: 4 << 20, OutsideUpperBytes: 1 << 20, HugePools: []resourceguard.HugePool{{PageSizeKB: 2048, Pages: 3}, {PageSizeKB: 1048576}}}
	targets := []budget.QualifiedTarget{{VMMemoryBytes: 16 << 20, GuestUsableMemoryBytes: 11 << 20, Limits: low}, {VMMemoryBytes: 24 << 20, GuestUsableMemoryBytes: 14 << 20, Limits: high}}
	if err := guestHugeTransitionPeaks(targets); err == nil {
		t.Fatal("two valid steady states hid the 15 MiB independent transition peak")
	}
	targets[1].GuestUsableMemoryBytes = 15 << 20
	if err := guestHugeTransitionPeaks(targets); err != nil {
		t.Fatal(err)
	}
	if targets[0].Limits.HugePools[0].Pages != 1 {
		t.Fatal("transition peak mutated the source target")
	}
	targets[1].Limits.HugePools[1].PageSizeKB = 4096
	if err := guestHugeTransitionPeaks(targets); err == nil {
		t.Fatal("foreign hstate promoted")
	}
}

func TestGuestHugeHostCannotUpgradeHistoricalReport(t *testing.T) {
	_, _, _, _, r := issuerFixture(t)
	if err := r.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(r)
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{"null", `""`, `"` + strings.Repeat("1", 64) + `"`} {
		fields["guest_huge_host_sha256"] = json.RawMessage(extra)
		b, _ := json.Marshal(fields)
		var got Report
		if json.Unmarshal(b, &got) == nil {
			t.Fatal("historical report substituted Host source")
		}
	}
	r.ProtocolVersion = 4
	r.Scope = guestHugeReportScope
	r.GuestArtifactSHA256 = strings.Repeat("a", 64)
	if err := r.Validate(); err == nil {
		t.Fatal("new report accepted no independent physical Host evidence")
	}
}
