//go:build linux && amd64

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func TestB3SystemClosureBindsExactReviewedKernel(t *testing.T) {
	root, raw := normalSystemCompleteFixture(t)
	old, err := resourceguard.DecodeNormalSystemSourceManifest(raw)
	if err != nil {
		t.Fatal(err)
	}
	huge, err := resourceguard.LookupPhysicalKernelBuild(resourceguard.GuestHugePhysicalKernelProfileID)
	if err != nil || !huge.HugeMigrationPoolOnly() || !huge.ControlMetadataGuard() || !huge.StrictPageCounterIRQBoundary() {
		t.Fatalf("reviewed independent kernel not recognized: %v", err)
	}
	if old.Kernel.HugeMigrationPoolOnly() {
		t.Fatal("legacy build inherited new Guest HugeTLB capability")
	}
	old.Kernel = huge
	bound, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	image, err := newNormalNativeImage(root)
	if err != nil {
		t.Fatal(err)
	}
	result, err := resourceguard.BuildNormalSystemClosureManifestJSON(bound, image.canonical, image.open, image.lstat)
	if err != nil {
		t.Fatal(err)
	}
	verified, err := resourceguard.DecodeNormalSystemSourceManifest(result)
	if err != nil || verified.Kernel != huge {
		t.Fatalf("System3 writer replaced the selected reviewed kernel: %v", err)
	}
	old.Kernel.KernelNotesSHA256 = strings.Repeat("1", 64)
	replaced, err := json.Marshal(old)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := resourceguard.BuildNormalSystemClosureManifestJSON(replaced, image.canonical, image.open, image.lstat); err == nil {
		t.Fatal("System3 accepted a foreign kernel element")
	}
	if _, err := generateNormalSystemManifestForKernel(root, normalTestPlan(), strings.Repeat("a", 64), 3, huge.ProfileID); err == nil {
		t.Fatal("explicit Guest HugeTLB generation lacked ordinary2 source lock")
	}
}
