package qualificationissuer

import (
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"testing"
)

func TestGuestHugeTargetsRequireCompleteIndependentIntent(t *testing.T) {
	c := collectorConfigUnit(t)
	c.ProtocolVersion = 3
	for i := range c.Targets {
		c.Targets[i].NormalMemoryMaxBytes = 128 << 20
		c.Targets[i].HugePools = []resourceguard.HugePool{{PageSizeKB: 2048, Pages: 16}, {PageSizeKB: 1048576}}
	}
	if err := c.Validate(); err != nil {
		t.Fatal(err)
	}
	raw, _ := json.Marshal(c)
	var round CollectorConfig
	if err := json.Unmarshal(raw, &round); err != nil {
		t.Fatal(err)
	}
	for _, version := range []uint32{1, 2} {
		if err := c.Targets[0].validateHugeIntent(version); err == nil {
			t.Fatal("legacy format accepted explicit pool")
		}
	}
	for _, pools := range [][]resourceguard.HugePool{nil, {}, {{PageSizeKB: 2048}, {PageSizeKB: 2048}}, {{PageSizeKB: 2048, Pages: ^control.Uint64(0)}}} {
		target := c.Targets[0]
		target.HugePools = pools
		if err := target.validateHugeIntent(3); err == nil {
			t.Fatal("invalid original hstate vector accepted")
		}
	}
	for _, v := range []string{`{"vm_memory_bytes":"4096","huge_pools":null}`, `{"vm_memory_bytes":"4096","huge_pools":[]}`} {
		var q QualifiedIntent
		if json.Unmarshal([]byte(v), &q) == nil {
			t.Fatal("null or empty target acquired semantics")
		}
	}
}
