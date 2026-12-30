//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"fmt"
	"io/fs"
	"os"
	"reflect"
	"runtime"
	"strings"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

func (g *Guard) InspectCompactGuestQualification(ctx context.Context) (CompactGuestQualification, error) {
	var zero CompactGuestQualification
	guest, bootstrap, err := g.inspectCompactStartupPhysical(ctx)
	if err != nil {
		return zero, err
	}
	_, raw, err := runtimeSource()
	if err != nil {
		return zero, err
	}
	var runtime RuntimeDocument
	if err := json.Unmarshal(raw, &runtime); err != nil {
		return zero, err
	}
	view, err := g.InspectState(ctx)
	if err != nil {
		return zero, err
	}
	sha, err := qualificationStateSHA(view)
	if err != nil {
		return zero, err
	}
	normal, outside, err := compactGuardBudget(guest.ConfirmedLimits, guest)
	if err != nil {
		return zero, err
	}
	proof := CompactGuestQualification{ProtocolVersion: 1, Scope: compactGuestQualificationScope,
		Incarnation: runtime.Incarnation, ConfigSecretUID: runtime.ConfigSecretUID, RuntimeSHA256: physicalDigest(raw),
		ResourceSourceSHA256: runtime.SourceSHA256, RootStateSHA256: sha, Guest: guest, Bootstrap: bootstrap,
		MinimumNormalBytes: control.Uint64(normal), Outside: outside}
	if err := proof.matchView(view); err != nil {
		return zero, err
	}
	return proof, nil
}

// Only the optional read-only qualification may be abandoned. A pending
// authenticated launch needs the same exclusive journal. Never publish one
// half of the physical proof, extend the deadline or reuse a partial sample.
func (g *Guard) qualificationCheckpoint(ctx context.Context) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if g.compactBegins.shouldYield() {
		return errCompactBeginPending
	}
	return nil
}

// The issuer needs a live PG boot. Until the original postmaster has
// registered and populated its own generation, do not make it wait for
// optional physical scans on every GET state. This is only a negative
// scheduling hint. No observation or grant can be derived from these bits.
// The caller holds the journal before looking at the registry, as in the
// array writer. A guard without a local producer keeps its original checks.
func (g *Guard) compactArraysBusyLocked() bool {
	value, ok := arrayGuardBindings.Load(g)
	if !ok {
		return false
	}
	b, ok := value.(*arrayGuardBinding)
	if !ok || b == nil || b.original == nil {
		return true
	}
	original := b.original
	original.mu.Lock()
	defer original.mu.Unlock()
	generation := original.current
	if original.failed || generation == nil || generation.retiring {
		return true
	}
	for _, complete := range generation.startup {
		if !complete {
			return true
		}
	}
	return false
}

// inspectCompactStartupPhysical reads the original Guard under its resource
// journal lock. The authenticated caller still joins it to the original
// Host and publishes only through a Compact-specific admission contract.
func (g *Guard) inspectCompactStartupPhysical(ctx context.Context) (CompactGuestStartup, bootprotocol.CompactGuestRootBootstrap, error) {
	var guest CompactGuestStartup
	var bootstrap bootprotocol.CompactGuestRootBootstrap
	if g == nil || ctx == nil || ctx.Err() != nil || g.config.ExecutionModel != TrustedControllerExecutionModel {
		return guest, bootstrap, ErrUnknown
	}
	if err := g.qualificationCheckpoint(ctx); err != nil {
		return guest, bootstrap, err
	}
	kernel, ok := g.kernel.(*linuxKernel)
	if !ok {
		return guest, bootstrap, ErrUnknown
	}
	source, raw, err := runtimeSource()
	if err != nil || source.CompactBoot == nil || source.Config != g.config {
		return guest, bootstrap, ErrUnknown
	}
	if err := g.qualificationCheckpoint(ctx); err != nil {
		return guest, bootstrap, err
	}
	err = g.withRecord(ctx, func(r *record, state *lockedState) error {
		if r.Bootstrap == nil || !r.Bootstrap.Applied || !r.Bootstrap.SystemPlacementObserved ||
			r.Birth == nil || r.Original != nil || r.Held != nil || sameBootstrapSource(source, r.Bootstrap.Original) != nil {
			return fmt.Errorf("compact startup requires the original Root with its unchanged bootstrap")
		}
		if g.compactArraysBusyLocked() {
			return ErrUnknown
		}
		read := func() (CompactGuestStartup, bootprotocol.CompactGuestRootBootstrap, error) {
			var zero bootprotocol.CompactGuestRootBootstrap
			if err := g.qualificationCheckpoint(ctx); err != nil {
				return CompactGuestStartup{}, zero, err
			}
			if err := checkOriginalCompactKernelRoles(state, source, raw, r.Identity); err != nil {
				return CompactGuestStartup{}, zero, err
			}
			if err := g.qualificationCheckpoint(ctx); err != nil {
				return CompactGuestStartup{}, zero, err
			}
			if err := kernel.VerifyProcess(*r.Birth); err != nil {
				return CompactGuestStartup{}, zero, err
			}
			if err := g.qualificationCheckpoint(ctx); err != nil {
				return CompactGuestStartup{}, zero, err
			}
			actual, err := g.snapshotBounds(r.Identity, source.Limits)
			if err != nil {
				return CompactGuestStartup{}, zero, err
			}
			limits, err := r.view(actual).ConfirmedLimits()
			if err != nil || !reflect.DeepEqual(limits, source.Limits) {
				return CompactGuestStartup{}, zero, fmt.Errorf("compact live Guard limits differ from original startup")
			}
			if err := g.qualificationCheckpoint(ctx); err != nil {
				return CompactGuestStartup{}, zero, err
			}
			out, err := readCompactGuestPhysical(r.Identity, *source.CompactBoot, uint64(actual.GuestMemTotalBytes))
			if err != nil {
				return CompactGuestStartup{}, zero, err
			}
			witness, err := readOriginalCompactPhysicalWitness(state, raw, out)
			if err != nil {
				return CompactGuestStartup{}, zero, err
			}
			if err := g.qualificationCheckpoint(ctx); err != nil {
				return CompactGuestStartup{}, zero, err
			}
			split, err := readOriginalCompactRoleCgroups(state, kernel, raw, r.Identity, witness.PhysicalSHA256, limits)
			if err != nil {
				return CompactGuestStartup{}, zero, err
			}
			originalBootstrap, err := readOriginalCompactRootBootstrap(state, r.Bootstrap.Original, witness)
			if err != nil {
				return CompactGuestStartup{}, zero, err
			}
			out.PrivateMemoryBytes, out.ArraysMemoryBytes = uint64(split.Private.MemoryMaxBytes), uint64(split.Arrays.MemoryMaxBytes)
			out.ConfirmedLimits = limits
			if _, _, err := compactGuardBudget(limits, out); err != nil {
				return CompactGuestStartup{}, zero, err
			}
			return out, originalBootstrap, nil
		}
		first, firstBootstrap, err := read()
		if err != nil {
			return err
		}
		second, secondBootstrap, err := read()
		if err != nil {
			return err
		}
		if !reflect.DeepEqual(first, second) || firstBootstrap != secondBootstrap {
			return fmt.Errorf("compact original Guard changed across collection")
		}
		if err := g.qualificationCheckpoint(ctx); err != nil {
			return err
		}
		guest = first
		bootstrap = firstBootstrap
		return nil
	})
	return guest, bootstrap, err
}

// readCompactGuestPhysical uses the original root-controlled kernel paths.
// Its caller holds the original Root transaction and binds the returned boot
// and limits to that transaction. No resource or allocator control is changed.
func readCompactGuestPhysical(id Identity, policy bootprotocol.CompactBoot, memTotal uint64) (CompactGuestStartup, error) {
	var guest CompactGuestStartup
	if runtime.GOARCH != "amd64" || os.Getuid() != 0 || os.Geteuid() != 0 || os.Getpagesize() != 4096 || id.Validate() != nil || policy.Validate() != nil {
		return guest, fmt.Errorf("compact physical source requires original amd64 Guest Root")
	}
	paths := []string{"/proc/sys/kernel/osrelease", "/proc/sys/kernel/random/boot_id", "/proc/cmdline",
		"/proc/zoneinfo", "/sys/devices/system/cpu/possible", "/proc/swaps"}
	values := make([]string, len(paths))
	for i, path := range paths {
		var err error
		values[i], err = kernelText(path)
		if err != nil {
			return guest, err
		}
	}
	ref := CompactKernelForPolicy(&policy)
	notes, err := physicalKernelNotes()
	if err != nil {
		return guest, err
	}
	noteSHA := physicalDigest(notes)
	if values[0] != ref.KernelRelease || values[1] != id.GuestBootID || values[4] != "0" ||
		strings.Join(strings.Fields(values[5]), " ") != "Filename Type Size Used Priority" || noteSHA != ref.KernelNotesSHA256 {
		return guest, fmt.Errorf("compact running kernel, boot, CPU or no-swap proof differs")
	}
	// An absent compiled-out control is distinct from an unreadable sysfs.
	if err := compactRequireFS(os.Stat); err != nil {
		return guest, err
	}
	for _, path := range []string{"/sys/devices/system/memory/auto_online_blocks", "/proc/sys/vm/compaction_proactiveness",
		"/sys/module/virtio_mem", "/sys/kernel/mm/transparent_hugepage", "/sys/kernel/mm/ksm"} {
		if _, err := os.Lstat(path); !os.IsNotExist(err) {
			return guest, fmt.Errorf("compact physical control must be compiled out: %s", path)
		}
	}
	present, presentMovable, low, movable, err := compactZoneAccounting(values[3])
	if err != nil {
		return guest, err
	}
	if err := policy.MatchGuestZones(ref.KernelRelease, ref.KernelArtifactSHA256, values[2], 4096, low, movable, memTotal); err != nil {
		return guest, err
	}
	hard, err := readReadonlyKernelPIDHardLimit()
	if err != nil {
		return guest, err
	}
	pid, err := readNumber("/proc/sys/kernel/pid_max", false)
	if err != nil {
		return guest, err
	}
	if err := matchCompactKernelPIDBoot(policy, values[2], hard, pid); err != nil {
		return guest, err
	}
	alloc, err := readCompactAllocator(present, presentMovable, hard)
	if err != nil {
		return guest, err
	}
	if policy.ProtocolVersion == 2 {
		alloc.ConcurrentTaskLimit, err = readReadonlyKernelBound("/proc/sys/kernel/neonvm_task_limit", bootprotocol.CompactV2TaskLimit, bootprotocol.CompactV2TaskLimit)
		if err != nil {
			return guest, err
		}
	}
	return CompactGuestStartup{
		Identity: id, Kernel: ref, ObservedNotesSHA256: noteSHA, KernelCommandLine: values[2],
		PageBytes: 4096, ManagedNonmovable: low, ManagedMovable: movable, UsableMemoryBytes: memTotal,
		PossibleCPUs: 1, Physical: alloc,
	}, nil
}

func matchCompactKernelPIDBoot(policy bootprotocol.CompactBoot, cmdline string, hard uint32, current uint64) error {
	if err := policy.ValidateKernelCommandLine(cmdline); err != nil {
		return err
	}
	if hard != policy.PIDHardLimit || current != uint64(hard) {
		return fmt.Errorf("compact current and hard kernel PID bounds differ")
	}
	return nil
}

func readCompactAllocator(present, presentMovable uint64, hard uint32) (CompactPhysicalBounds, error) {
	var zero CompactPhysicalBounds
	pcp, err := readNumber("/proc/sys/vm/percpu_pagelist_high_fraction", false)
	if err != nil || pcp < 8 || pcp > 0x7fffffff {
		return zero, fmt.Errorf("compact actual PCP high fraction differs")
	}
	free, err := readNumber("/proc/sys/vm/min_free_kbytes", false)
	if err != nil || free == 0 {
		return zero, fmt.Errorf("compact actual minimum free page input unavailable")
	}
	scale, err := readNumber("/proc/sys/vm/watermark_scale_factor", false)
	if err != nil || scale == 0 || scale > 3000 {
		return zero, fmt.Errorf("compact actual watermark scale differs")
	}
	boost, err := readNumber("/proc/sys/vm/watermark_boost_factor", false)
	if err != nil || boost != 0 {
		return zero, fmt.Errorf("compact kernel requires allocator watermark boost disabled")
	}
	return CompactPhysicalBounds{NonmovablePresentPages: present, MovablePresentPages: presentMovable,
		PIDHardLimit: hard, PageListHighFraction: uint32(pcp), MinFreeKiB: free, WatermarkScale: uint32(scale)}, nil
}

func compactZoneAccounting(raw string) (present, presentMovable, low, movable uint64, err error) {
	zones, err := parsePhysicalZoneInfo(raw)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	presentBytes, err := physicalNonMovable(zones)
	if err != nil {
		return 0, 0, 0, 0, err
	}
	managed := make(map[string]uint64, len(zones))
	current := ""
	for _, line := range strings.Split(raw, "\n") {
		fields := strings.Fields(line)
		switch {
		case len(fields) == 4 && fields[0] == "Node":
			current = fields[3]
		case len(fields) != 0 && fields[0] == "managed":
			if current == "" || len(fields) != 2 {
				return 0, 0, 0, 0, fmt.Errorf("compact managed pages lack a unique physical zone")
			}
			value, err := physicalUint(fields[1])
			if err != nil {
				return 0, 0, 0, 0, err
			}
			managed[current], current = value, ""
		}
	}
	for _, zone := range zones {
		n, ok := managed[zone.Name]
		if !ok || n > uint64(zone.PresentPages) {
			return 0, 0, 0, 0, fmt.Errorf("compact managed counter missing or exceeds present pages")
		}
		if zone.Name == "Movable" {
			movable = n
			presentMovable = uint64(zone.PresentPages)
		} else {
			low, err = normalInflightSum(low, n)
			if err != nil {
				return 0, 0, 0, 0, err
			}
		}
	}
	if movable == 0 || low == 0 {
		return 0, 0, 0, 0, fmt.Errorf("compact physical partition needs nonzero managed zones")
	}
	return presentBytes / 4096, presentMovable, low, movable, nil
}

// Enforce the presence of the kernel filesystems before treating absent
// feature paths as proof that the known Compact kernel compiled them out.
func compactRequireFS(stat func(string) (fs.FileInfo, error)) error {
	for _, path := range []string{"/proc/sys/vm", "/sys/devices/system", "/sys/module", "/sys/kernel/mm"} {
		info, err := stat(path)
		if err != nil || !info.IsDir() {
			return fmt.Errorf("compact original kernel filesystem unavailable at %s", path)
		}
	}
	return nil
}
