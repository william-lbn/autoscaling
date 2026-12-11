//go:build linux

package resourceguard

import (
	"errors"
	"testing"
)

func TestPhysicalKernelCapabilityReaderProfiles(t *testing.T) {
	const boot = "memhp_default_state=online_movable cgroup.memory=nokmem,nosocket,nobpf neonvm.pid_max_limit=4096"
	for _, tc := range []struct {
		profile            string
		wantCaps, wantHard bool
	}{
		{"pg17-linux-6.12.26-physical-component-v1", false, false},
		{NormalV1PhysicalKernelProfileID, true, false},
		{NormalV1PIDCappedPhysicalKernelProfileID, true, true},
		{NormalSplitV1PhysicalKernelProfileID, true, true},
		{NormalSplitMetadataV1PhysicalKernelProfileID, true, true},
		{GuestHugePhysicalKernelProfileID, true, true},
	} {
		t.Run(tc.profile, func(t *testing.T) {
			o := physicalFixture(t)
			if tc.wantCaps {
				ref, err := LookupPhysicalKernelBuild(tc.profile)
				if err != nil {
					t.Fatal(err)
				}
				o.KernelRelease, o.KernelNotesSHA256 = ref.KernelRelease, ref.KernelNotesSHA256
			}
			selected, err := physicalKernelObservationBuild(o.KernelRelease, o.KernelNotesSHA256)
			if err != nil || selected != tc.profile {
				t.Fatalf("exact build: %q %v", selected, err)
			}
			capsCalls, hardCalls := 0, 0
			readCaps := func() (PhysicalKernelRuntimeCapabilities, error) {
				capsCalls++
				return *normalV1PhysicalFixture(t).RuntimeCapabilities, nil
			}
			readHard := func(command string) (uint32, error) {
				hardCalls++
				if command != boot {
					t.Fatalf("unexpected boot source: %q", command)
				}
				return 4096, nil
			}
			o.RuntimeCapabilities, err = observeKernelRuntimeCapabilities(selected, boot, readCaps, readHard)
			if err != nil || (capsCalls == 1) != tc.wantCaps || (hardCalls == 1) != tc.wantHard {
				t.Fatalf("reads caps=%d hard=%d: %v", capsCalls, hardCalls, err)
			}
			if err = o.Validate(); err != nil {
				t.Fatal(err)
			}
		})
	}
	readFailure := errors.New("source unavailable")
	good := func() (PhysicalKernelRuntimeCapabilities, error) {
		return *normalV1PhysicalFixture(t).RuntimeCapabilities, nil
	}
	hardFailure := func(string) (uint32, error) { return 0, readFailure }
	if caps, err := observeKernelRuntimeCapabilities(GuestHugePhysicalKernelProfileID, boot, good, hardFailure); caps != nil || !errors.Is(err, readFailure) {
		t.Fatalf("missing original PID source: %v %v", caps, err)
	}
	if caps, err := observeKernelRuntimeCapabilities(GuestHugePhysicalKernelProfileID, boot+" lsm=landlock", good, hardFailure); caps != nil || err == nil || errors.Is(err, readFailure) {
		t.Fatalf("boot override: %v %v", caps, err)
	}
}
