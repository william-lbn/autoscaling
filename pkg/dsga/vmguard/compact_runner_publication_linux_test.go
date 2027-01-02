//go:build linux

package vmguard

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func compactTestOriginal(t *testing.T) (*lockedState, string, Birth, budget.ObjectRef, InitialBootstrapPublication, compactInitialHostObservation) {
	t.Helper()
	state, dir := initialBootTestState(t)
	source := initialBootModelSource(t)
	kernel, err := resourceguard.LookupPhysicalKernelBuild(resourceguard.CompactFixedV1PhysicalKernelProfileID)
	if err != nil {
		t.Fatal(err)
	}
	source.OriginalBase, source.Identity.MinimumBytes, source.Identity.MaximumBytes = 1<<30, 1<<30, 1<<30
	source.CompactBoot = &bootprotocol.CompactBoot{ProtocolVersion: 1, MemoryBytes: 1 << 30, CPUMillicores: 500,
		KernelCoreKiB: 192 << 10, KernelSHA256: kernel.KernelArtifactSHA256, PIDHardLimit: 301}
	source.KernelBuildSHA256 = kernel.KernelArtifactSHA256
	source.SMPMaximum, source.SMPArgument = 1, "cpus=1,maxcpus=1,sockets=1,cores=1,threads=1"
	ref, err := initialBootFreeze(state, source)
	if err != nil {
		t.Fatal(err)
	}
	cpus := json.RawMessage(`[{"vcpus-count":1,"qom-path":"/machine/unattached/device[0]"}]`)
	hash := strings.Repeat("ab", 32)
	observed := compactInitialHostObservation{
		Memory: bootprotocol.FixedMemoryQMPInputs{
			Version: []byte(`{"qemu":{"major":8,"minor":1,"micro":5}}`), Machine: []byte(`{"size":1073741824}`),
			Devices: []byte(`[]`), Summary: []byte(`{"base-memory":1073741824,"plugged-memory":0}`),
			Backends: []byte(`[{"host-nodes":[],"id":"pc.ram","policy":"default","size":1073741824}]`),
		},
		CPUs: cpus, CPUQuota: "50000 100000", CgroupPath: "/guest",
		Hardware: initialBootHardware{source.SMPArgument, 1, initialBootSHA(cpus), hash, hash},
	}
	ref, err = initialBootAppend(state, ref, initialBootCanonicalEvidence(observed))
	if err != nil {
		t.Fatal(err)
	}
	challenge, err := initialBootChallenge(source, ref)
	if err != nil {
		t.Fatal(err)
	}
	physical := bootprotocol.CompactGuestPhysicalReceipt{ProtocolVersion: 1, Scope: bootprotocol.CompactGuestPhysicalScope, Challenge: challenge,
		GuestBootID: "12345678-1234-1234-1234-123456789abc", KernelNotesSHA256: kernel.KernelNotesSHA256, PhysicalSHA256: hash,
		GuestUsableBytes: 1030402048}
	sha, err := physical.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	root := bootprotocol.CompactGuestRootBootstrap{ProtocolVersion: 1, Scope: bootprotocol.CompactGuestRootBootstrapScope,
		PhysicalReceiptSHA256: sha, ResourceBootstrapSHA: hash, RoleCompletionSHA: hash}
	base, err := initialBootReadFile(state, initialBootFile(1))
	if err != nil {
		t.Fatal(err)
	}
	birth := Birth{ProtocolVersion: 2, Identity: source.Identity, StateClaim: source.StateClaim,
		InitialMode: &InitialBootstrapMode{ProtocolVersion: 2, Scope: initialModeScope, FixedMemory: true,
			OriginalBaseBytes: source.OriginalBase, RuntimeSHA256: source.RuntimeSHA256, ResourceSHA256: source.ResourceSHA256,
			ConfigSecretUID: source.ConfigSecretUID, KernelBuildSHA256: source.KernelBuildSHA256}}
	proof := InitialBootstrapPublication{ProtocolVersion: 3, Scope: compactRunnerPublicationScope,
		CompletedEntryJSON: base, Compact: &CompactBootstrapPublication{Physical: physical, Root: root}}
	return state, dir, birth, source.BirthClaim, proof, observed
}

func TestCompactRunnerCompletionRequiresOriginalFixedAndRoot(t *testing.T) {
	_, _, birth, claim, proof, observed := compactTestOriginal(t)
	raw, err := json.Marshal(proof)
	if err != nil || strings.Contains(string(raw), `"completion":`) {
		t.Fatalf("compact proof carries the dynamic completion: %v", err)
	}
	var decoded InitialBootstrapPublication
	if err := json.Unmarshal(raw, &decoded); err != nil {
		t.Fatal(err)
	}
	if _, _, quota, actual, err := decoded.InspectCompactOriginal(birth, claim); err != nil || actual != *proof.Compact || quota != observed.CPUQuota {
		t.Fatalf("compact original proof failed: %+v %v", actual, err)
	}

	var checks runnerValidation
	for i := 0; i < 2; i++ {
		if err := checks.completion(birth, claim, decoded); err != nil {
			t.Fatal(err)
		}
	}
	first := checks.lastCompletion.Load()
	if first == nil {
		t.Fatal("no confirmed completion")
	}
	decoded.CompletedEntryJSON[0] ^= 1
	if checks.completion(birth, claim, decoded) == nil {
		t.Fatal("accepted modified stage")
	}
	decoded.CompletedEntryJSON[0] ^= 1
	old := birth.InitialMode.ResourceSHA256
	birth.InitialMode.ResourceSHA256 = ""
	if checks.completion(birth, claim, decoded) == nil {
		t.Fatal("accepted changed source")
	}
	birth.InitialMode.ResourceSHA256 = old
	if checks.lastCompletion.Load() != first || !first.same(birth, claim, decoded) {
		t.Fatal("lost immutable original")
	}
	decoded.Compact.Root.PhysicalReceiptSHA256 = strings.Repeat("cd", 32)
	if checks.completion(birth, claim, decoded) == nil {
		t.Fatal("accepted changed root after success")
	}
	if err := validateInitialLifecyclePublication(birth, claim, decoded); err == nil {
		t.Fatal("accepted replacement original Root receipt")
	}
	mixed := strings.TrimSuffix(string(raw), "}") + `,"completion":null}`
	if json.Unmarshal([]byte(mixed), &decoded) == nil {
		t.Fatal("accepted mixed dynamic/compact publication envelope")
	}
}

func installCompactTestOriginal(t *testing.T, s *lockedState, p InitialBootstrapPublication) {
	t.Helper()
	for name, val := range map[string]any{
		compactHostPhysicalReceiptName: p.Compact.Physical,
		compactHostRootBootstrapName:   p.Compact.Root,
		compactHostCompletionName:      p,
	} {
		if err := initialBootInstall(s, name, initialBootCanonical(val)); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCompactProofOnlyRetainsConfirmedOriginal(t *testing.T) {
	s, _, b, ref, p, observed := compactTestOriginal(t)
	var l linuxInitialLifecycle
	if l.confirmCompact(s, b, ref, p) == nil || l.compactOriginal.Load() != nil {
		t.Fatal("missing witness accepted")
	}
	installCompactTestOriginal(t, s, p)
	if err := l.confirmCompact(s, b, ref, p); err != nil {
		t.Fatal(err)
	}
	v := l.compactOriginal.Load()
	if v == nil || v.cgroup != observed.CgroupPath || v.hardware != observed.Hardware {
		t.Fatal("incorrect projection")
	}
	same, err := l.compactProof(b, ref, p)
	if err != nil || same != v {
		t.Fatal("not reusing verified bytes")
	}
}

func TestCompactProofRereadsEveryWitness(t *testing.T) {
	s, dir, b, ref, p, _ := compactTestOriginal(t)
	installCompactTestOriginal(t, s, p)
	var l linuxInitialLifecycle
	if err := l.confirmCompact(s, b, ref, p); err != nil {
		t.Fatal(err)
	}
	for _, file := range l.compactOriginal.Load().files {
		path := filepath.Join(dir, file.name)
		modified := append([]byte(nil), file.raw...)
		modified[len(modified)/2] ^= 1
		if err := os.WriteFile(path, modified, 0600); err != nil {
			t.Fatal(err)
		}
		if err := l.confirmCompact(s, b, ref, p); err == nil {
			t.Fatal("same-size replacement accepted", file.name)
		}
		if err := os.WriteFile(path, file.raw, 0600); err != nil {
			t.Fatal(err)
		}
		if err := l.confirmCompact(s, b, ref, p); err != nil {
			t.Fatal(err)
		}
	}
}

func TestCompactProofRejectsChangedSources(t *testing.T) {
	s, _, b, ref, p, _ := compactTestOriginal(t)
	installCompactTestOriginal(t, s, p)
	var l linuxInitialLifecycle
	if err := l.confirmCompact(s, b, ref, p); err != nil {
		t.Fatal(err)
	}
	v := l.compactOriginal.Load()
	reject := func() {
		t.Helper()
		if x, err := l.compactProof(b, ref, p); err == nil || x != nil || l.compactOriginal.Load() != v {
			t.Fatal("reused changed original")
		}
	}
	p.CompletedEntryJSON[0] ^= 1
	reject()
	p.CompletedEntryJSON[0] ^= 1
	old := p.Compact.Root.RoleCompletionSHA
	p.Compact.Root.RoleCompletionSHA = ""
	reject()
	p.Compact.Root.RoleCompletionSHA = old
	runtime := b.InitialMode.RuntimeSHA256
	b.InitialMode.RuntimeSHA256 = ""
	reject()
	b.InitialMode.RuntimeSHA256 = runtime
	uid := ref.UID
	ref.UID = ""
	reject()
	ref.UID = uid
	if x, err := l.compactProof(b, ref, p); x != v || err != nil {
		t.Fatal("original lost")
	}
}

func TestCompactProofDisambiguatesJournalAndHost(t *testing.T) {
	id := Identity{VMUID: "original"}
	v := LiveBandwidth{Identity: id, Device: 1, Inode: 2, MilliCPU: 750, PeriodUS: 100000, Current: func() bool { return true }}
	a := compactCPUGroupObservation{device: v.Device, inode: v.Inode, quota: "75000 100000"}
	if compareCompactCPU(a, a, nil, id) != nil || compareCompactCPU(a, a, &v, id) != nil {
		t.Fatal("stable read rejected")
	}
	v.Current = func() bool { return false }
	if err := compareCompactCPU(a, a, &v, id); err == nil || !strings.Contains(err.Error(), "journal invalidated") {
		t.Fatal(err)
	}
	for _, change := range []func(*compactCPUGroupObservation){
		func(b *compactCPUGroupObservation) { b.inode++ },
		func(b *compactCPUGroupObservation) { b.quota = "50000 100000" },
		func(b *compactCPUGroupObservation) { b.leaf = "/changed" },
	} {
		b := a
		change(&b)
		if err := compareCompactCPU(a, b, &v, id); err == nil || !strings.Contains(err.Error(), "group or quota changed") {
			t.Fatal(err)
		}
	}
}
