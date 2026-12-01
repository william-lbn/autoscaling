package qualificationissuer

import (
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"testing"
)

func TestGuestHugeCreationTarget(t *testing.T) {
	original := resourceguard.Limits{MemoryMaxBytes: 64 << 20, OutsideUpperBytes: 16 << 20, HugePools: []resourceguard.HugePool{{PageSizeKB: 2048, Pages: 32}, {PageSizeKB: 1048576}}}
	q := QualifiedIntent{VMMemoryBytes: 100 << 20, NormalMemoryMaxBytes: 64 << 20, HugePools: []resourceguard.HugePool{{PageSizeKB: 2048, Pages: 10}, {PageSizeKB: 1048576}}}
	target, err := q.GuestHugeCreationTarget(original)
	if err != nil || target.OutsideUpperBytes != original.OutsideUpperBytes {
		t.Fatal(target, err)
	}
	target.HugePools[0].Pages++
	if q.HugePools[0].Pages != 10 {
		t.Fatal("mutable target aliases original SKU")
	}
	q.NormalMemoryMaxBytes++
	if _, err = q.GuestHugeCreationTarget(original); err == nil {
		t.Fatal("overlapping Guest target accepted")
	}
	q.NormalMemoryMaxBytes = 1 << 20
	q.HugePools[0].Pages = 33
	if _, err = q.GuestHugeCreationTarget(original); err == nil {
		t.Fatal("pool beyond immutable ceiling")
	}
	q.HugePools = q.HugePools[:1]
	if _, err = q.GuestHugeCreationTarget(original); err == nil {
		t.Fatal("lost zero-count hstate")
	}
}
