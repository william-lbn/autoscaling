//go:build linux

package vmguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"slices"
	"strconv"
	"strings"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"golang.org/x/sys/unix"
)

const compactHostPhysicalReceiptName = "initial-compact-guest-physical.receipt.json"
const compactHostRootBootstrapName = "initial-compact-root-bootstrap.receipt.json"
const compactPhysicalCommitPhase = 0x20
const compactRootBootstrapPhase = 0x21

type compactInitialHostObservation struct {
	Memory     bootprotocol.FixedMemoryQMPInputs `json:"memory"`
	CPUs       json.RawMessage                   `json:"cpu_topology"`
	CPUQuota   string                            `json:"cpu_max"`
	CgroupPath string                            `json:"cgroup_path"`
	Hardware   initialBootHardware               `json:"hardware"`
}

// observeCompactInitialHost runs under the original launch process lock.
// It verifies both Lease identities and binds all observations to the one
// original pidfd and UUID. This stage sends only read-only QMP commands.
func (l *linuxInitialLifecycle) observeCompactInitialHost(ctx context.Context, source initialBootSource,
	process *initialBootProcess, challenge bootprotocol.InitialPrebootChallenge) (compactInitialHostObservation, error) {
	var out compactInitialHostObservation
	if source.validate() != nil || source.CompactBoot == nil || challenge.Validate() != nil ||
		challenge.SourceSHA256 != initialBootSHA(initialBootCanonical(source)) ||
		challenge.Identity != bootprotocol.RunnerIdentity(source.Identity) || challenge.RuntimeSHA256 != source.RuntimeSHA256 ||
		challenge.ResourceSHA256 != source.ResourceSHA256 || challenge.ConfigSecretUID != source.ConfigSecretUID {
		return out, fmt.Errorf("original compact Host challenge differs")
	}
	if err := l.recheckInitialAuthority(ctx, source); err != nil {
		return out, err
	}
	out, err := l.readCompactHostQMP(ctx, source, process, challenge, nil)
	if err != nil {
		return compactInitialHostObservation{}, err
	}
	if err := l.recheckInitialAuthority(ctx, source); err != nil {
		return compactInitialHostObservation{}, err
	}
	return out, nil
}

func (l *linuxInitialLifecycle) readCompactHostQMP(ctx context.Context, source initialBootSource,
	process *initialBootProcess, challenge bootprotocol.InitialPrebootChallenge, live *LiveBandwidth) (compactInitialHostObservation, error) {
	var out compactInitialHostObservation
	connection, err := l.q.connect(ctx)
	if err != nil {
		return out, fmt.Errorf("open original compact QMP: %w", err)
	}
	defer connection.close()
	if err := process.checkPeer(connection, source); err != nil {
		return out, fmt.Errorf("verify original compact QMP peer: %w", err)
	}
	calls := []struct {
		name string
		args any
		dest *json.RawMessage
	}{
		{"query-version", nil, &out.Memory.Version},
		{"qom-get", struct {
			Path     string `json:"path"`
			Property string `json:"property"`
		}{"/machine", "memory"}, &out.Memory.Machine},
		{"query-memory-devices", nil, &out.Memory.Devices},
		{"query-memory-size-summary", nil, &out.Memory.Summary},
		{"query-memdev", nil, &out.Memory.Backends},
		{"query-hotpluggable-cpus", nil, &out.CPUs},
	}
	for _, call := range calls {
		raw, err := initialQMPCommand(ctx, l.q, connection, call.name, call.args)
		if err != nil {
			return compactInitialHostObservation{}, fmt.Errorf("read original compact QMP %s: %w", call.name, err)
		}
		*call.dest = raw
	}
	out.CPUs, err = compactCPUInventory(out.CPUs)
	if err != nil {
		return compactInitialHostObservation{}, err
	}
	// Birth always uses the immutable contract. Runtime substitutes only
	// the settled entitlement in a private copy. No cgroup value ever
	// becomes its own expected target.
	policy := *source.CompactBoot
	if live != nil {
		if !live.valid(source.Identity) {
			return compactInitialHostObservation{}, fmt.Errorf("compact CPU change in progress")
		}
		policy.CPUMillicores = live.MilliCPU
	}
	before, err := process.observeCompactCPUGroup(ctx, l.r, source, policy.CPUMillicores)
	if err != nil {
		return compactInitialHostObservation{}, fmt.Errorf("read original compact QEMU CPU quota: %w", err)
	}
	out.CgroupPath, out.CPUQuota = before.leaf, before.quota
	if live != nil && !before.matchesBandwidth(*live) {
		return compactInitialHostObservation{}, fmt.Errorf("current compact CPU cgroup differs from settled intent")
	}
	if err := policy.MatchHost(challenge, out.Memory, out.CPUs, out.CPUQuota); err != nil {
		return compactInitialHostObservation{}, err
	}
	out.Hardware, err = readInitialBootHardwareCurrent(ctx, l.q, connection, process, source, out.CPUs)
	if err != nil {
		return compactInitialHostObservation{}, fmt.Errorf("read original compact QEMU hardware: %w", err)
	}
	after, err := process.observeCompactCPUGroup(ctx, l.r, source, policy.CPUMillicores)
	if err != nil {
		return compactInitialHostObservation{}, fmt.Errorf("recheck original compact QEMU CPU quota: %w", err)
	}
	if err := compareCompactCPU(before, after, live, source.Identity); err != nil {
		return compactInitialHostObservation{}, err
	}
	if err := process.checkPeer(connection, source); err != nil {
		return compactInitialHostObservation{}, fmt.Errorf("recheck original compact QMP peer: %w", err)
	}
	return out, nil
}

// A changed host reading and a lost journal witness invalidate the same
// observation, but only the former proves the two kernel reads differed.
func compareCompactCPU(before, after compactCPUGroupObservation, live *LiveBandwidth, id Identity) error {
	if before != after {
		return fmt.Errorf("original compact QEMU CPU group or quota changed")
	}
	if live != nil && !live.valid(id) {
		return fmt.Errorf("compact CPU journal invalidated during hardware read")
	}
	return nil
}

// The original Host WAL embeds the CPU reply as JSON. Hash the same JSON
// encoding on the initial read and on the live read after Guest startup.
func compactCPUInventory(wire json.RawMessage) (json.RawMessage, error) {
	if control.ValidateJSON(wire, qmpFrameLimit, 4096) != nil {
		return nil, fmt.Errorf("invalid original compact QMP CPU inventory")
	}
	return json.Marshal(wire)
}

func compactInitialBootArgv(cmd *exec.Cmd, id Identity, policy bootprotocol.CompactBoot) (string, error) {
	if cmd == nil || len(cmd.Args) < 2 || cmd.Process != nil || id.Validate() != nil || policy.Validate() != nil ||
		id.MinimumBytes != policy.MemoryBytes || id.MaximumBytes != policy.MemoryBytes {
		return "", fmt.Errorf("unstarted original compact QEMU and frozen fixed memory required")
	}
	args, executable := cmd.Args[1:], cmd.Path
	if filepath.Base(executable) == "cgexec" {
		if len(args) < 4 {
			return "", fmt.Errorf("bad original compact wrapper")
		}
		executable, args = args[2], args[3:]
	}
	if !filepath.IsAbs(executable) || filepath.Clean(executable) != executable {
		return "", fmt.Errorf("absolute original compact QEMU required")
	}
	wanted, err := bootprotocol.InitialMemoryArguments(bootprotocol.InitialMemoryFixed,
		uint64(policy.MemoryBytes), uint64(policy.MemoryBytes), uint64(policy.MemoryBytes))
	if err != nil {
		return "", err
	}
	seenMemory, seenKernel, seenPrelaunch := false, false, false
	for i := 0; i < len(args); i++ {
		key, v, assigned := strings.Cut(args[i], "=")
		if key == "-S" {
			if assigned || seenPrelaunch {
				return "", fmt.Errorf("original compact QEMU requires one prelaunch stop")
			}
			seenPrelaunch = true
			continue
		}
		if assigned && slices.Contains([]string{"-m", "-append", "-object", "-numa", "-device", "-smp"}, key) {
			return "", fmt.Errorf("compact launch requires separate arguments")
		}
		if !slices.Contains([]string{"-m", "-append", "-object", "-numa", "-device"}, key) {
			continue
		}
		if i+1 == len(args) {
			return "", fmt.Errorf("incomplete original compact QEMU argument")
		}
		i++
		v = args[i]
		switch key {
		case "-m":
			if seenMemory || v != wanted[1] {
				return "", fmt.Errorf("original compact QEMU memory argument differs")
			}
			seenMemory = true
		case "-append":
			if seenKernel || policy.ValidateKernelCommandLine(v) != nil {
				return "", fmt.Errorf("original compact kernel command line differs")
			}
			seenKernel = true
		case "-object":
			if strings.HasPrefix(v, "memory-backend-") {
				return "", fmt.Errorf("original compact QEMU must use implicit pc.ram only")
			}
		case "-numa":
			return "", fmt.Errorf("original compact QEMU requires implicit single NUMA node")
		case "-device":
			if strings.Contains(v, "virtio-mem") || strings.Contains(v, "balloon") {
				return "", fmt.Errorf("original compact QEMU cannot add memory devices")
			}
		}
	}
	cpus, _, err := initialBootSMPFromCommand(cmd, true)
	if !seenMemory || !seenKernel || !seenPrelaunch || err != nil || cpus != 1 {
		return "", fmt.Errorf("original compact QEMU requires explicit memory, kernel partition, prelaunch stop and one vCPU")
	}
	return executable, nil
}

// freezeCompactHostObservation records the same original wire fields as a
// preboot challenge. The pre-read digest stays internal. A challenge sent to
// Guest must instead bind the resulting persisted base_observed entry.
func (l *linuxInitialLifecycle) freezeCompactHostObservation(ctx context.Context, s *lockedState,
	source initialBootSource, ref initialBootRef, process *initialBootProcess) error {
	challenge := initialPrebootChallenge{ProtocolVersion: 1, Scope: bootprotocol.InitialPrebootScope,
		SourceSHA256: ref.OriginalSHA256, Nonce: ref.Nonce, HostStageSHA256: ref.TailSHA256,
		Identity: bootprotocol.RunnerIdentity(source.Identity), RuntimeSHA256: source.RuntimeSHA256,
		ResourceSHA256: source.ResourceSHA256, ConfigSecretUID: source.ConfigSecretUID,
		KernelBuildSHA256: source.KernelBuildSHA256, OriginalBase: source.OriginalBase,
		BusinessMinimum: source.Identity.MinimumBytes, Maximum: source.Identity.MaximumBytes}
	observed, err := l.observeCompactInitialHost(ctx, source, process, challenge)
	if err != nil {
		return fmt.Errorf("observe original compact Host before Guest boot: %w", err)
	}
	ref, err = initialBootAppend(s, ref, initialBootCanonicalEvidence(observed))
	if err != nil {
		return fmt.Errorf("persist original compact Host base observation: %w", err)
	}
	if err = l.resumeCompactInitialGuest(ctx, source, process); err != nil {
		return fmt.Errorf("release original compact Guest after Host observation: %w", err)
	}
	guestChallenge, err := initialBootChallenge(source, ref)
	if err != nil {
		return err
	}
	stream, err := openInitialBootChannel(ctx, l.r.engine.dir, process, source)
	if err != nil {
		return err
	}
	defer stream.close()
	receipt, err := stream.prepareCompactPhysical(ctx, guestChallenge)
	if err != nil {
		return err
	}
	refBuild := resourceguard.CompactKernelForPolicy(source.CompactBoot)
	if refBuild.KernelNotesSHA256 == "" || receipt.KernelNotesSHA256 != refBuild.KernelNotesSHA256 {
		return fmt.Errorf("compact original Guest physical kernel notes differ")
	}
	if err := l.recheckInitialAuthority(ctx, source); err != nil {
		return err
	}
	if err := initialBootInstall(s, compactHostPhysicalReceiptName, initialBootCanonical(receipt)); err != nil {
		return err
	}
	if err := l.recheckInitialAuthority(ctx, source); err != nil {
		return err
	}
	if err := stream.commitCompactPhysical(ctx, receipt); err != nil {
		return err
	}
	root, err := stream.readCompactRootBootstrap(ctx, receipt)
	if err != nil {
		return err
	}
	if err := l.recheckInitialAuthority(ctx, source); err != nil {
		return err
	}
	if err := initialBootInstall(s, compactHostRootBootstrapName, initialBootCanonical(root)); err != nil {
		return err
	}
	base, err := initialBootReadFile(s, initialBootFile(1))
	if err != nil {
		return err
	}
	if len(base) == 0 {
		return fmt.Errorf("original compact base observation missing")
	}
	proof := &InitialBootstrapPublication{ProtocolVersion: 3, Scope: compactRunnerPublicationScope, CompletedEntryJSON: base,
		Compact: &CompactBootstrapPublication{Physical: receipt, Root: root}}
	if _, err := validateCompactBootstrapPublication(l.r.birth, l.r.engine.binding, *proof); err != nil {
		return err
	}
	if err := initialBootInstall(s, compactHostCompletionName, initialBootCanonical(proof)); err != nil {
		return err
	}
	l.mu.Lock()
	l.ready = proof
	l.mu.Unlock()
	return nil
}

// resumeCompactInitialGuest is called once after base_observed is durable. The
// original launch worker owns the only permitted transition from QEMU prelaunch.
// On an unknown write or reply outcome, the worker closes the same original process.
func (l *linuxInitialLifecycle) resumeCompactInitialGuest(ctx context.Context, source initialBootSource, process *initialBootProcess) error {
	if !initialQMPIOEnabled(ctx, l.q) {
		return fmt.Errorf("compact Guest release needs original initial QMP authority")
	}
	connection, err := l.q.connect(ctx)
	if err != nil {
		return err
	}
	defer connection.close()
	if err = process.checkPeer(connection, source); err != nil {
		return err
	}
	if err = l.recheckInitialAuthority(ctx, source); err != nil {
		return err
	}
	if err = process.checkPeer(connection, source); err != nil {
		return err
	}
	return compactGuestResume(ctx, l.q, connection)
}

func compactGuestResume(ctx context.Context, q *nativeQMP, connection *qmpConnection) error {
	raw, err := initialQMPCommand(ctx, q, connection, "query-status", nil)
	if err != nil {
		return err
	}
	var status struct {
		State   string `json:"status"`
		Running *bool  `json:"running"`
	}
	if json.Unmarshal(raw, &status) != nil || status.State != "prelaunch" || status.Running == nil || *status.Running {
		return fmt.Errorf("original compact QEMU is not in prelaunch")
	}
	_, err = initialQMPCommand(ctx, q, connection, "cont", nil)
	return err
}

func (c *initialBootChannel) prepareCompactPhysical(ctx context.Context, want bootprotocol.InitialPrebootChallenge) (bootprotocol.CompactGuestPhysicalReceipt, error) {
	var zero bootprotocol.CompactGuestPhysicalReceipt
	if c == nil {
		return zero, fmt.Errorf("original compact boot channel missing")
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.source.CompactBoot == nil || !c.challengeMatchesSource(want) {
		return zero, c.failLocked(fmt.Errorf("original compact Host challenge source differs"))
	}
	stop, err := c.beginLocked(ctx, 0)
	if err != nil {
		return zero, err
	}
	defer stop()
	if err := bootprotocol.WriteInitialPrebootChallenge(c.conn, want); err != nil {
		return zero, c.failLocked(err)
	}
	got, err := bootprotocol.ReadCompactGuestPhysicalReceipt(c.conn)
	if err != nil {
		return zero, c.failLocked(err)
	}
	if err := got.MatchChallenge(want); err != nil {
		return zero, c.failLocked(err)
	}
	if err := c.process.checkPeer(&qmpConnection{conn: c.conn}, c.source); err != nil {
		return zero, c.failLocked(err)
	}
	c.compactPhysical = &got
	c.phase = compactPhysicalCommitPhase
	return got, nil
}

func (c *initialBootChannel) commitCompactPhysical(ctx context.Context, receipt bootprotocol.CompactGuestPhysicalReceipt) error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.source.CompactBoot == nil || c.compactPhysical == nil || *c.compactPhysical != receipt ||
		!c.challengeMatchesSource(receipt.Challenge) {
		return c.failLocked(fmt.Errorf("original compact physical confirmation differs"))
	}
	stop, err := c.beginLocked(ctx, compactPhysicalCommitPhase)
	if err != nil {
		return err
	}
	defer stop()
	sha, err := receipt.SHA256()
	if err != nil {
		return c.failLocked(err)
	}
	commit := bootprotocol.CompactHostPhysicalCommit{ProtocolVersion: 1, Scope: bootprotocol.CompactHostPhysicalCommitScope, ReceiptSHA256: sha}
	if err := bootprotocol.WriteCompactHostPhysicalCommit(c.conn, commit); err != nil {
		return c.failLocked(err)
	}
	c.phase = compactRootBootstrapPhase
	return nil
}

func (c *initialBootChannel) readCompactRootBootstrap(ctx context.Context, receipt bootprotocol.CompactGuestPhysicalReceipt) (bootprotocol.CompactGuestRootBootstrap, error) {
	var zero bootprotocol.CompactGuestRootBootstrap
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.compactPhysical == nil || *c.compactPhysical != receipt {
		return zero, c.failLocked(fmt.Errorf("compact Root bootstrap lacks its original physical acknowledgement"))
	}
	stop, err := c.beginLocked(ctx, compactRootBootstrapPhase)
	if err != nil {
		return zero, err
	}
	defer stop()
	got, err := bootprotocol.ReadCompactGuestRootBootstrap(c.conn)
	if err != nil {
		return zero, c.failLocked(err)
	}
	if err := got.MatchPhysical(receipt); err != nil {
		return zero, c.failLocked(err)
	}
	if err := c.process.checkPeer(&qmpConnection{conn: c.conn}, c.source); err != nil {
		return zero, c.failLocked(err)
	}
	c.closeLocked()
	return got, nil
}

func (p *initialBootProcess) compactCgroup() (string, error) {
	if err := p.alive(); err != nil {
		return "", err
	}
	fd, err := unix.Openat(int(p.proc.Fd()), "cgroup", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return "", err
	}
	f := os.NewFile(uintptr(fd), "original-qemu-cgroup")
	defer f.Close()
	raw, err := io.ReadAll(io.LimitReader(f, 4097))
	if err != nil || len(raw) > 4096 {
		return "", fmt.Errorf("original QEMU cgroup membership unreadable")
	}
	return compactCgroupPath(string(raw))
}

func compactCgroupPath(raw string) (string, error) {
	line := strings.TrimSuffix(raw, "\n")
	value, ok := strings.CutPrefix(line, "0::")
	if !ok || strings.ContainsAny(value, "\r\n\x00") || !strings.HasPrefix(value, "/") || path.Clean(value) != value {
		return "", fmt.Errorf("compact CPU requires one original cgroup v2 membership")
	}
	return value, nil
}

func readCompactCPUHierarchy(root, leafFD int, leaf string, milli uint32) (string, error) {
	var actual string
	for group := leaf; ; group = path.Dir(group) {
		directory, name := root, strings.TrimPrefix(path.Join(group, "cpu.max"), "/")
		if group == leaf {
			directory, name = leafFD, "cpu.max"
		}
		fd, err := unix.Openat2(directory, name, &unix.OpenHow{
			Flags: unix.O_RDONLY | unix.O_CLOEXEC, Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
		})
		if errors.Is(err, unix.ENOENT) && group == "/" && group != leaf {
			break // The real hierarchy root may not expose its own quota.
		}
		if err != nil {
			kind := "ancestor"
			if group == leaf {
				kind = "leaf"
			}
			return "", fmt.Errorf("open compact %s cpu.max: %w", kind, err)
		}
		f := os.NewFile(uintptr(fd), "original-qemu-cpu.max")
		raw, readErr := io.ReadAll(io.LimitReader(f, 129))
		closeErr := f.Close()
		value := strings.TrimSpace(string(raw))
		if readErr != nil || closeErr != nil || len(raw) > 128 || !compactAncestorHasCPU(value, milli) {
			return "", fmt.Errorf("original compact CPU hierarchy does not provide the frozen allocation")
		}
		if group == leaf {
			actual = value
		}
		if group == "/" {
			break
		}
	}
	return actual, nil
}

func compactAncestorHasCPU(value string, milli uint32) bool {
	fields := strings.Fields(value)
	if len(fields) != 2 || milli == 0 || milli > 1000 {
		return false
	}
	period, err := strconv.ParseUint(fields[1], 10, 64)
	if err != nil || period == 0 || period > math.MaxUint64/uint64(milli) {
		return false
	}
	if fields[0] == "max" {
		return true
	}
	quota, err := strconv.ParseUint(fields[0], 10, 64)
	return err == nil && quota > 0 && quota <= math.MaxUint64/1000 && quota*1000 >= period*uint64(milli)
}
