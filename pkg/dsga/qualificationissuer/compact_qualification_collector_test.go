package qualificationissuer

import (
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"k8s.io/apimachinery/pkg/api/resource"
)

func TestCompactQualifiedTargetIsExactlyOneFrozenShape(t *testing.T) {
	limits := resourceguard.Limits{MemoryMaxBytes: 352 << 20, OutsideUpperBytes: 625 << 20,
		SystemMemoryMaxBytes: 16 << 20, PidsMaxTasks: 256, AddressSpaceMaxBytes: 768 << 20,
		HugePools: []resourceguard.HugePool{{PageSizeKB: 2048}}}
	source := resourceguard.SourceConfig{Limits: limits, CompactBoot: &bootprotocol.CompactBoot{MemoryBytes: 1 << 30}}
	proof := resourceguard.CompactGuestQualification{Guest: resourceguard.CompactGuestStartup{
		UsableMemoryBytes: 1030402048, ConfirmedLimits: limits}, MinimumNormalBytes: 274006016,
		Outside: resourceguard.GuestQualificationOutside{SystemBytes: 16 << 20, KernelAndInitialRootBytes: 409600000,
			ConditionalOccupiedBytes: 136785920, CPUStockPaidBytes: 262144, PCPFreeReserveBytes: 15089664,
			WatermarkFreeReserveBytes: 3989504, TotalBytes: 582504448}}
	target, err := compactQualifiedTarget(proof, source, 1<<30, []QualifiedIntent{{VMMemoryBytes: 1 << 30}})
	if err != nil || target.VMMemoryBytes != 1<<30 || target.GuestUsableMemoryBytes != control.Uint64(proof.Guest.UsableMemoryBytes) ||
		target.SystemOutsidePGBytes+target.TransitionBytes+target.SafetyBytes != limits.OutsideUpperBytes {
		t.Fatalf("original compact target differs: %+v, %v", target, err)
	}
	for _, intents := range [][]QualifiedIntent{
		nil,
		{{VMMemoryBytes: 2 << 30}},
		{{VMMemoryBytes: 1 << 30, NormalMemoryMaxBytes: 128 << 20}},
		{{VMMemoryBytes: 1 << 30}, {VMMemoryBytes: 2 << 30}},
	} {
		if _, err := compactQualifiedTarget(proof, source, 1<<30, intents); err == nil {
			t.Fatalf("compact original proof admitted a different target: %+v", intents)
		}
	}
	proof.Outside.TotalBytes = limits.OutsideUpperBytes + 1
	if _, err := compactQualifiedTarget(proof, source, 1<<30, []QualifiedIntent{{VMMemoryBytes: 1 << 30}}); err == nil {
		t.Fatal("compact target admitted an unreserved Outside budget")
	}
}

func TestCompactHostCPUUsesExactNodeCapacity(t *testing.T) {
	if got, ok := compactExactHostMillicores(resource.MustParse("128")); !ok || got != 128000 {
		t.Fatalf("128 CPU is a supported Host, got %d %v", got, ok)
	}
	for _, text := range []string{"0", "-1", "500.1m"} {
		if _, ok := compactExactHostMillicores(resource.MustParse(text)); ok {
			t.Fatalf("accepted inexact or nonpositive Host capacity %s", text)
		}
	}
}
