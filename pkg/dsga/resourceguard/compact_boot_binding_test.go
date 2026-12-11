package resourceguard

import (
	"encoding/json"
	"errors"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

func compactBindingSource(t *testing.T) SourceConfig {
	t.Helper()
	_, _, command := fixtureGuard(t)
	source := sourceFixture(command)
	source.Config.ExecutionModel = TrustedControllerExecutionModel
	source.Config.SystemCgroup = true
	source.Limits = Limits{
		MemoryMaxBytes: 352 << 20, OutsideUpperBytes: 625 << 20, SystemMemoryMaxBytes: 16 << 20,
		PidsMaxTasks: 256, AddressSpaceMaxBytes: 768 << 20,
		HugePools: []HugePool{{PageSizeKB: 2048}, {PageSizeKB: 1048576}},
	}
	source.CompactBoot = &bootprotocol.CompactBoot{ProtocolVersion: 1, MemoryBytes: 1 << 30, CPUMillicores: 500,
		KernelCoreKiB: 192 << 10, KernelSHA256: compactFixedKernelBuild().KernelArtifactSHA256, PIDHardLimit: 301}
	return source
}

func compactBindingRuntime(t *testing.T, source SourceConfig) (RuntimeDocument, []byte) {
	t.Helper()
	raw, err := json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	runtime := RuntimeDocument{ProtocolVersion: 1, Incarnation: strings.Repeat("ab", 16),
		ConfigSecretUID: "original-config-uid", SourceSHA256: physicalDigest(raw), SourceJSON: raw}
	wire, err := json.Marshal(runtime)
	if err != nil {
		t.Fatal(err)
	}
	return runtime, wire
}

func TestCompactFrozenSourceRequiresOriginalAdmission(t *testing.T) {
	source := compactBindingSource(t)
	runtime, raw := compactBindingRuntime(t, source)
	got, err := runtime.Source()
	if err != nil || got.CompactBoot == nil || *got.CompactBoot != *source.CompactBoot {
		t.Fatalf("compact source did not round trip: %v", err)
	}
	if plan, err := DeriveRuntimeBootRequirements(raw, map[string][]byte{RuntimeResourceAssetName: raw}); !errors.Is(err, ErrCompactBootNeedsOriginalAdmission) || plan.Enabled() {
		t.Fatalf("legacy virtio path accepted compact source: %v", err)
	}
	legacy := source
	legacy.CompactBoot = nil
	legacyRuntime, legacyRaw := compactBindingRuntime(t, legacy)
	if _, err := DeriveRuntimeBootRequirements(legacyRaw, map[string][]byte{RuntimeResourceAssetName: legacyRaw}); err != nil {
		t.Fatalf("existing plan no longer derives: %v", err)
	}
	nullPolicy := strings.TrimSuffix(string(legacyRuntime.SourceJSON), "}") + `,"compact_boot":null}`
	var decoded SourceConfig
	if json.Unmarshal([]byte(nullPolicy), &decoded) == nil {
		t.Fatal("explicit absent policy accepted")
	}
	for _, mutate := range []func(*SourceConfig){
		func(s *SourceConfig) { s.CompactBoot.KernelSHA256 = strings.Repeat("ab", 32) },
		func(s *SourceConfig) { s.Config.ExecutionModel = "" },
		func(s *SourceConfig) { s.Limits.PidsMaxTasks = 0 },
		func(s *SourceConfig) { s.Limits.HugePools[0].Pages = 1 },
		func(s *SourceConfig) { s.Limits.OutsideUpperBytes = 800 << 20 },
	} {
		changed := compactBindingSource(t)
		mutate(&changed)
		if changed.Validate() == nil {
			t.Fatal("changed compact source accepted")
		}
	}
	if ref, err := LookupPhysicalKernelBuild(CompactFixedV1PhysicalKernelProfileID); err != nil ||
		ref != compactFixedKernelBuild() || ref.StrictPageCounterIRQBoundary() {
		t.Fatalf("compact registry incorrectly confers old dynamic qualification: %+v, %v", ref, err)
	}
}

func TestCompactStartupRequiresSameOriginalRunnerAndRoot(t *testing.T) {
	source := compactBindingSource(t)
	t.Run("historical v1", func(t *testing.T) { checkOriginalCompactBinding(t, source) })
	source.CompactBoot = &bootprotocol.CompactBoot{
		ProtocolVersion: 2, MemoryBytes: 1 << 30, CPUMillicores: 500, KernelCoreKiB: 192 << 10,
		KernelSHA256: compactFixedV2KernelBuild().KernelArtifactSHA256, PIDHardLimit: 4096, ConcurrentTaskLimit: 300,
	}
	t.Run("independent task budget v2", func(t *testing.T) { checkOriginalCompactBinding(t, source) })
}

func checkOriginalCompactBinding(t *testing.T, source SourceConfig) {
	t.Helper()
	ref := CompactKernelForPolicy(source.CompactBoot)
	args, err := source.CompactBoot.KernelArguments()
	if err != nil {
		t.Fatal(err)
	}
	runtime, raw := compactBindingRuntime(t, source)
	h := strings.Repeat("ab", 32)
	challenge := bootprotocol.InitialPrebootChallenge{
		HostStageSHA256: h, ProtocolVersion: 1, Scope: bootprotocol.InitialPrebootScope, SourceSHA256: h, Nonce: h,
		RuntimeSHA256: physicalDigest(raw), ResourceSHA256: runtime.SourceSHA256, ConfigSecretUID: runtime.ConfigSecretUID,
		KernelBuildSHA256: source.CompactBoot.KernelSHA256, OriginalBase: 1 << 30, BusinessMinimum: 1 << 30, Maximum: 1 << 30,
		Identity: bootprotocol.RunnerIdentity{VMUID: source.Config.VMUID, Incarnation: runtime.Incarnation, RunnerPodUID: "runner-one",
			RunnerBootID: strings.Repeat("cd", 16), NodeUID: "node-one", MinimumBytes: 1 << 30, MaximumBytes: 1 << 30, BlockBytes: 8 << 20},
	}
	memory := bootprotocol.FixedMemoryQMPInputs{
		Version:  []byte(`{"qemu":{"major":8,"minor":1,"micro":5}}`),
		Machine:  []byte(`{"size":1073741824}`),
		Devices:  []byte(`[]`),
		Summary:  []byte(`{"base-memory":1073741824,"plugged-memory":0}`),
		Backends: []byte(`[{"host-nodes":[],"id":"pc.ram","policy":"default","size":1073741824}]`),
	}
	cpus := json.RawMessage(`[{"vcpus-count":1,"qom-path":"/machine/unattached/device[0]"}]`)
	guest := CompactGuestStartup{
		Identity: Identity{VMUID: source.Config.VMUID, ComputeInstanceID: source.Config.ComputeInstanceID,
			GuestBootID: "12345678-1234-1234-1234-123456789abc", CgroupDevice: 2, CgroupInode: 100, SystemCgroupDevice: 2, SystemCgroupInode: 101},
		Kernel: ref, ObservedNotesSHA256: ref.KernelNotesSHA256,
		KernelCommandLine: "console=ttyS0 " + strings.Join(args, " "), PageBytes: 4096, ManagedNonmovable: 47000, ManagedMovable: 204563,
		UsableMemoryBytes: 1030402048, PossibleCPUs: 1, PrivateMemoryBytes: 32 << 20, ArraysMemoryBytes: 32 << 20,
		ConfirmedLimits: source.Limits,
		Physical: CompactPhysicalBounds{NonmovablePresentPages: 50000, MovablePresentPages: 207000,
			PIDHardLimit: source.CompactBoot.PIDHardLimit, ConcurrentTaskLimit: source.CompactBoot.ConcurrentTaskLimit, PageListHighFraction: 64, MinFreeKiB: 1024, WatermarkScale: 10},
	}
	physical, err := compactGuestPhysicalProjection(guest)
	if err != nil {
		t.Fatal(err)
	}
	receipt := bootprotocol.CompactGuestPhysicalReceipt{
		ProtocolVersion: 1, Scope: bootprotocol.CompactGuestPhysicalScope, Challenge: challenge,
		GuestBootID: guest.Identity.GuestBootID, KernelNotesSHA256: guest.ObservedNotesSHA256,
		PhysicalSHA256: physicalDigest(physical), GuestUsableBytes: control.Uint64(guest.UsableMemoryBytes),
	}
	if err := CheckCompactStartupBinding(raw, challenge, memory, cpus, "50000 100000", receipt, guest); err != nil {
		t.Fatal(err)
	}
	foreignReceipt := receipt
	foreignReceipt.PhysicalSHA256 = strings.Repeat("ac", 32)
	if CheckCompactStartupBinding(raw, challenge, memory, cpus, "50000 100000", foreignReceipt, guest) == nil {
		t.Fatal("replacement original physical witness accepted")
	}
	for name, change := range map[string]func(*CompactGuestStartup){
		"replacement Guest":      func(s *CompactGuestStartup) { s.Identity.GuestBootID = "12345678-1234-1234-1234-123456789abd" },
		"replacement Compute":    func(s *CompactGuestStartup) { s.Identity.ComputeInstanceID = "replacement" },
		"missing system cgroup":  func(s *CompactGuestStartup) { s.Identity.SystemCgroupInode = 0 },
		"mixed kernel proof":     func(s *CompactGuestStartup) { s.Kernel.KernelConfigSHA256 = h },
		"reported notes only":    func(s *CompactGuestStartup) { s.ObservedNotesSHA256 = h },
		"two possible CPUs":      func(s *CompactGuestStartup) { s.PossibleCPUs = 2 },
		"changed admitted limit": func(s *CompactGuestStartup) { s.ConfirmedLimits.PidsMaxTasks++ },
		"changed task budget":    func(s *CompactGuestStartup) { s.Physical.ConcurrentTaskLimit++ },
		"changed PID bound":      func(s *CompactGuestStartup) { s.Physical.PIDHardLimit++ },
		"Normal envelope EOM":    func(s *CompactGuestStartup) { s.ArraysMemoryBytes = 160 << 20 },
		"present below managed":  func(s *CompactGuestStartup) { s.Physical.NonmovablePresentPages = 42000 },
		"present exceeds VM":     func(s *CompactGuestStartup) { s.Physical.MovablePresentPages = 250000 },
		"unknown allocator":      func(s *CompactGuestStartup) { s.Physical.PageListHighFraction = 0 },
	} {
		t.Run(name, func(t *testing.T) {
			changed := guest
			change(&changed)
			if CheckCompactStartupBinding(raw, challenge, memory, cpus, "50000 100000", receipt, changed) == nil {
				t.Fatal("changed original binding accepted")
			}
		})
	}
	if CheckCompactStartupBinding(append(append([]byte(nil), raw...), ' '), challenge, memory, cpus, "50000 100000", receipt, guest) == nil {
		t.Fatal("replacement runtime bytes accepted")
	}
	shortOutside := guest.ConfirmedLimits
	shortOutside.OutsideUpperBytes = 550 << 20
	if _, _, err := compactGuardBudget(shortOutside, guest); err == nil {
		t.Fatal("accepted incomplete original Outside budget")
	}
	normal, proof, err := compactGuardBudget(guest.ConfirmedLimits, guest)
	if err != nil || normal != 274006016 || proof.TotalBytes != 582504448 ||
		proof.KernelAndInitialRootBytes != 409600000 || proof.ConditionalOccupiedBytes != 136785920 ||
		proof.PCPFreeReserveBytes != 15089664 || proof.WatermarkFreeReserveBytes != 3989504 ||
		proof.CompactionFreeReserveBytes != 0 {
		t.Fatalf("unexpected compact original physical terms: normal=%d outside=%+v err=%v", normal, proof, err)
	}
}
