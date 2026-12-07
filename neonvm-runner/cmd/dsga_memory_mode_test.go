package main

import (
	"strings"
	"testing"
)

func TestRunnerFixedBusinessBoundsKeepExistingVirtioMemoryMode(t *testing.T) {
	cfg, spec := initialRunnerModel(t)
	spec.Guest.MemorySlots.Max = spec.Guest.MemorySlots.Min
	args, err := initialBootMemoryArguments(cfg, spec)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(args, " ")
	if !strings.Contains(joined, "size=256M,slots=1,maxmem=1024M") ||
		!strings.Contains(joined, "virtio-mem-pci,id=vm0") {
		t.Fatalf("current Runner lost its frozen virtio memory mode: %s", joined)
	}
}
