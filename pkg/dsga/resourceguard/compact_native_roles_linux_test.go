//go:build linux

package resourceguard

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCompactNativeArrayUsesFrozenPhysicalKernel(t *testing.T) {
	source := compactBindingSource(t)
	var document RuntimeDocument
	if err := json.Unmarshal(compactRoleRuntimeFixture(t, source), &document); err != nil {
		t.Fatal(err)
	}
	model := arrayPopulateContext{Original: ProcessIdentity{Identity: Identity{
		VMUID: source.Config.VMUID, ComputeInstanceID: source.Config.ComputeInstanceID,
	}}}
	document.ProtocolVersion = 2
	document.ComputeStartup = nil
	old, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := arrayPopulateKernelBuild(model, source, old); err == nil {
		t.Fatal("compact array selected root metadata from an old runtime")
	}
	document.ProtocolVersion = 3
	document.ComputeStartup = &RuntimeComputeStartup{ProtocolVersion: 1, WorkloadName: "compact-compute",
		NativeConfigSHA256: strings.Repeat("ab", 32), ControlKeyID: "original-control"}
	raw, err := json.Marshal(document)
	if err != nil {
		t.Fatal(err)
	}
	ref, err := arrayPopulateKernelBuild(model, source, raw)
	if err != nil || ref != compactFixedKernelBuild() || ref == (PhysicalKernelBuildReference{}) {
		t.Fatalf("exact Compact physical kernel rejected: %+v %v", ref, err)
	}
	model.Original.Identity.ComputeInstanceID = "replacement"
	if _, err := arrayPopulateKernelBuild(model, source, raw); err == nil {
		t.Fatal("compact array accepted another Compute instance")
	}
}

func TestCompactKernelRoleControlsCoverOriginalRoleAndAllocator(t *testing.T) {
	plan := NormalV1KernelAllocatorControls{PIDMax: 301, MinFreeKBytes: 1024, WatermarkScaleFactor: 10,
		PerCPUPagelistHighFraction: 64}
	got := map[string]uint64{}
	for _, v := range compactRoleKernelWrites(plan) {
		if _, duplicate := got[v.path]; duplicate {
			t.Fatalf("role control %q appears twice", v.path)
		}
		got[v.path] = v.value
	}
	for path, value := range map[string]uint64{"/proc/sys/user/max_user_namespaces": 0, "/proc/sys/kernel/modules_disabled": 1,
		"/proc/sys/vm/watermark_boost_factor": 0, "/proc/sys/vm/percpu_pagelist_high_fraction": 64,
		"/proc/sys/vm/watermark_scale_factor": 10, "/proc/sys/vm/min_free_kbytes": 1024} {
		if v, exists := got[path]; !exists || v != value {
			t.Fatalf("role control %q = %v, exists=%v", path, v, exists)
		}
	}
	if len(got) != 6 {
		t.Fatal("unexpected mutable kernel control in Compact role setup")
	}
}
