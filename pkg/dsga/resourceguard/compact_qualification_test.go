package resourceguard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

func TestCompactQualificationSourceBindsOriginalState(t *testing.T) {
	g, kernel, bootstrap, c := systemFixture(t)
	source := compactBindingSource(t)
	bootstrap.Limits = source.Limits
	kernel.e.GuestMemTotalBytes = 1030402048
	kernel.e.AddressSpace = &AddressSpaceEvidence{Irreversible: true}
	kernel.e.TaskLimit = &TaskLimitEvidence{MaxTasks: ^control.Uint64(0)}
	ctx := context.Background()
	if _, err := g.Bootstrap(ctx, bootstrap); err != nil {
		t.Fatal(err)
	}
	if _, err := g.placeSystem(ctx, fixturePlacement(kernel)); err != nil {
		t.Fatal(err)
	}
	view, err := g.InspectState(ctx)
	if err != nil {
		t.Fatal(err)
	}
	view.Birth = &ProcessIdentity{ProtocolVersion: 1, Identity: view.Identity, PostmasterPID: c.PostmasterPID,
		PostmasterStartTicks: c.PostmasterStartTicks, AddressSpaceMaxBytes: bootstrap.Limits.AddressSpaceMaxBytes}
	rootSHA, err := qualificationStateSHA(view)
	if err != nil {
		t.Fatal(err)
	}
	runtime, wire := compactBindingRuntime(t, source)
	ref := compactFixedKernelBuild()
	guest := CompactGuestStartup{
		Identity: view.Identity, Kernel: ref, ObservedNotesSHA256: ref.KernelNotesSHA256, PossibleCPUs: 1,
		UsableMemoryBytes: 1030402048, KernelCommandLine: "kernelcore=196608K neonvm.pid_max_limit=301 " + bootprotocol.CompactMemoryAccountingArg, PageBytes: 4096,
		ManagedNonmovable: 47000, ManagedMovable: 204563, PrivateMemoryBytes: 32 << 20, ArraysMemoryBytes: 32 << 20,
		ConfirmedLimits: source.Limits,
		Physical: CompactPhysicalBounds{NonmovablePresentPages: 50000, MovablePresentPages: 207000,
			PIDHardLimit: 301, PageListHighFraction: 64, MinFreeKiB: 1024, WatermarkScale: 10},
	}
	n, outside, err := compactGuardBudget(source.Limits, guest)
	if err != nil {
		t.Fatal(err)
	}
	bootRaw, err := json.Marshal(view.Bootstrap)
	if err != nil {
		t.Fatal(err)
	}
	bound := bootprotocol.CompactGuestRootBootstrap{ProtocolVersion: 1, Scope: bootprotocol.CompactGuestRootBootstrapScope,
		PhysicalReceiptSHA256: strings.Repeat("ab", 32), ResourceBootstrapSHA: physicalDigest(bootRaw), RoleCompletionSHA: strings.Repeat("bc", 32)}
	proof := CompactGuestQualification{ProtocolVersion: 1, Scope: compactGuestQualificationScope, Incarnation: runtime.Incarnation,
		ConfigSecretUID: runtime.ConfigSecretUID, RuntimeSHA256: physicalDigest(wire), ResourceSourceSHA256: runtime.SourceSHA256,
		RootStateSHA256: rootSHA, Guest: guest, Bootstrap: bound, MinimumNormalBytes: control.Uint64(n), Outside: outside}
	view.CompactGuestQualification = &proof
	raw, err := json.Marshal(view)
	if err != nil {
		t.Fatal(err)
	}
	var roundtrip View
	if err := json.Unmarshal(raw, &roundtrip); err != nil || roundtrip.CompactGuestQualification == nil {
		t.Fatalf("compact original view did not round trip: %v", err)
	}
	for _, change := range []func(*View){
		func(v *View) { v.Birth = nil },
		func(v *View) { v.IssuerFloorEpoch++ },
		func(v *View) { v.Actual.GuestMemTotalBytes++ },
		func(v *View) { v.NormalQuotaProtocolVersion = 1 },
		func(v *View) { v.CompactGuestQualification.Outside.PCPFreeReserveBytes-- },
		func(v *View) { v.CompactGuestQualification.Bootstrap.ResourceBootstrapSHA = strings.Repeat("cd", 32) },
	} {
		var changed View
		if err := json.Unmarshal(raw, &changed); err != nil {
			t.Fatal(err)
		}
		change(&changed)
		if changed.Validate() == nil {
			t.Fatal("changed original compact evidence accepted")
		}
	}
}
