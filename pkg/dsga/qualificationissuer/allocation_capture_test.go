package qualificationissuer

import (
	"encoding/json"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
)

func TestAllocationCaptureRequiresExactFreshBase(t *testing.T) {
	_, _, base, _, _ := normalAllocationSourceFixture(t)
	raw, err := json.Marshal(base)
	if err != nil {
		t.Fatal(err)
	}
	for _, k := range []string{"equal", "id", "runner", "target", "restart", "missing", "empty"} {
		t.Run(k, func(t *testing.T) {
			var fresh budget.PlatformQualification
			if err := json.Unmarshal(raw, &fresh); err != nil {
				t.Fatal(err)
			}
			switch k {
			case "id":
				fresh.ReportID += "other"
			case "runner":
				fresh.RunnerPodUID += "other"
			case "target":
				fresh.Targets[0].GuestUsableMemoryBytes++
			case "restart":
				fresh.RunnerRestartCount++
			case "missing":
				fresh.Targets = nil
			case "empty":
				if sameAllocationBase(budget.PlatformQualification{}, budget.PlatformQualification{}) {
					t.Fatal("empty base")
				}
				return
			}
			if sameAllocationBase(fresh, base) != (k == "equal") {
				t.Fatal("incorrect proof selection")
			}
		})
	}
}
