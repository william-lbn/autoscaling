//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"golang.org/x/sys/unix"
)

func compactRoleRuntimeFixture(t *testing.T, source SourceConfig) []byte {
	t.Helper()
	d := runtimeTemplatesFullFixture(t)
	var envelope runtimePolicyTemplates
	if err := json.Unmarshal(d.PolicyTemplatesJSON, &envelope); err != nil {
		t.Fatal(err)
	}
	ref := compactFixedKernelBuild()
	for i := range envelope.Templates {
		template := &envelope.Templates[i]
		var fields map[string]any
		if err := json.Unmarshal(template.Policy, &fields); err != nil {
			t.Fatal(err)
		}
		switch template.Asset {
		case "dsga-physical-kernel.json":
			fields["profile_id"], fields["kernel_release"] = ref.ProfileID, ref.KernelRelease
			fields["kernel_notes_sha256"], fields["kernel_artifact_sha256"], fields["kernel_config_sha256"] = ref.KernelNotesSHA256, ref.KernelArtifactSHA256, ref.KernelConfigSHA256
		case "dsga-kernel-bootstrap.json":
			fields["protocol_version"], fields["profile_id"], fields["max_user_namespaces"] = 2, ref.ProfileID, "0"
			fields["controls"].(map[string]any)["pid_max"] = source.CompactBoot.PIDHardLimit
		case "dsga-prebootstrap-system.json":
			fields["protocol_version"], fields["physical_profile_id"], fields["boot_memory_upper_bytes"] = 3, ref.ProfileID, source.Limits.SystemMemoryMaxBytes
		case "dsga-normal-split.json":
			fields["protocol_version"], fields["memory_origin_protocol_version"], fields["physical_profile_id"] = 4, 2, ref.ProfileID
			fields["private_memory_max_bytes"], fields["initial_arrays_memory_max_bytes"] = "33554432", "33554432"
		}
		policy, err := json.Marshal(fields)
		if err != nil {
			t.Fatal(err)
		}
		template.Policy = policy
	}
	return compactFixtureDocument(t, source, runtimeTemplatesEnvelope(envelope.Templates))
}

func TestCompactRolesPersistExactAuthorizedCgroups(t *testing.T) {
	source := compactBindingSource(t)
	runtime := compactRoleRuntimeFixture(t, source)
	ctx := context.Background()
	journalDir := filepath.Join(t.TempDir(), "guard-journal")
	if err := os.Mkdir(journalDir, 0700); err != nil {
		t.Fatal(err)
	}
	state, err := lockState(ctx, journalDir)
	if err != nil {
		t.Fatal(err)
	}
	defer state.close()
	var st unix.Stat_t
	if err := unix.Fstat(int(state.dir.Fd()), &st); err != nil {
		t.Fatal(err)
	}
	id := Identity{VMUID: source.Config.VMUID, ComputeInstanceID: source.Config.ComputeInstanceID,
		GuestBootID: "12345678-1234-1234-1234-123456789abc", CgroupDevice: 2, CgroupInode: 100, SystemCgroupDevice: 2, SystemCgroupInode: 101}
	k := &splitFixtureKernel{snapshot: NormalSplitTopologySnapshot{
		Identity: id, StateDevice: control.Uint64(st.Dev), StateInode: control.Uint64(st.Ino),
		Parent: normalSplitNode{Device: 2, Inode: 100, MemoryMaxBytes: math.MaxUint64, PidsMaxTasks: math.MaxUint64,
			SwapMaxBytes: math.MaxUint64, Empty: true, RootControlled: true, MemoryHighUnlimited: true},
	}}
	guest := CompactGuestStartup{Identity: id, PossibleCPUs: 1, PageBytes: 4096, ManagedNonmovable: 47000, ManagedMovable: 204563,
		Physical: CompactPhysicalBounds{NonmovablePresentPages: 50000, MovablePresentPages: 207000,
			PIDHardLimit: 301, PageListHighFraction: 64, MinFreeKiB: 1024, WatermarkScale: 10}}
	receipt := bootprotocol.CompactGuestPhysicalReceipt{PhysicalSHA256: strings.Repeat("ab", 32)}
	small := source.Limits
	small.OutsideUpperBytes = 480 << 20
	undersized := source
	undersized.Limits = small
	if err := prepareCompactRoleCgroups(ctx, state, k, compactRoleRuntimeFixture(t, undersized), small, guest, receipt, false); err == nil || len(k.writes) != 0 {
		t.Fatal("role changes preceded complete Compact Outside budget")
	}
	if err := prepareCompactRoleCgroups(ctx, state, k, runtime, source.Limits, guest, receipt, false); err != nil {
		t.Fatal(err)
	}
	before := len(k.writes)
	if before != 5 {
		t.Fatalf("original exact role writes were not performed: %v", k.writes)
	}
	snap, err := readOriginalCompactRoleCgroups(state, k, runtime, id, receipt.PhysicalSHA256, source.Limits)
	if err != nil || snap.Private.MemoryMaxBytes != 32<<20 || snap.Arrays.MemoryMaxBytes != 32<<20 || snap.Arrays.PidsMaxTasks != 1 {
		t.Fatalf("prepared original role snapshot differs: %+v %v", snap, err)
	}
	if err := prepareCompactRoleCgroups(ctx, state, k, runtime, source.Limits, guest, receipt, true); err != nil || len(k.writes) != before {
		t.Fatalf("verified replay retried role state changes: %v, writes=%v", err, k.writes)
	}
	k.snapshot.Arrays.Inode++
	if _, err := readOriginalCompactRoleCgroups(state, k, runtime, id, receipt.PhysicalSHA256, source.Limits); err == nil {
		t.Fatal("replacement array cgroup acquired original role identity")
	}
}
