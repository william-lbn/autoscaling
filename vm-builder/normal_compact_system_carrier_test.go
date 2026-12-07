//go:build linux && amd64

package main

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func TestNormalCompactSystem3UsesExactKernelAndLockedInventory(t *testing.T) {
	root, draft := normalSystemCompleteFixture(t)
	plan, base := normalTestPlan(), strings.Repeat("a", 64)
	profile := resourceguard.CompactFixedV1PhysicalKernelProfileID
	fixed, err := resourceguard.LookupPhysicalKernelBuild(profile)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err := resourceguard.DecodeNormalSystemSourceManifest(draft)
	if err != nil {
		t.Fatal(err)
	}
	manifest.Kernel = fixed
	selected, err := json.Marshal(manifest)
	if err != nil {
		t.Fatal(err)
	}
	image, err := newNormalNativeImage(root)
	if err != nil {
		t.Fatal(err)
	}
	raw, err := resourceguard.BuildNormalSystemClosureManifestJSON(selected, image.canonical, image.open, image.lstat)
	if err != nil {
		t.Fatal(err)
	}
	manifest, err = resourceguard.DecodeNormalSystemSourceManifest(raw)
	if err != nil || manifest.Kernel != fixed || manifest.ProfileID != resourceguard.NormalSystemSourceV3ProfileID {
		t.Fatalf("Compact System3 lost exact build binding: %v", err)
	}
	manifest.Kernel.KernelNotesSHA256 = strings.Repeat("b", 64)
	if manifest.Validate() == nil {
		t.Fatal("Compact System3 accepted different kernel notes")
	}
	if _, err := generateNormalSystemManifestForKernel(root, plan, base, 2, profile); err == nil {
		t.Fatal("Compact kernel was silently mapped into an old inventory")
	}
	if _, err := generateNormalSystemManifestForKernel(root, plan, base, 3, profile); err == nil {
		t.Fatal("Compact generation accepted missing locked ordinary inventory")
	}
}
