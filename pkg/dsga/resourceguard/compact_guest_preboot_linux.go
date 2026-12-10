//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

const compactGuestPhysicalStateName = "initial-compact-guest-physical.json"
const compactGuestPhysicalCommitName = "initial-compact-guest-physical.host-commit.json"
const compactGuestRootBootstrapName = "initial-compact-root-bootstrap.json"

func compactGuestPhysicalChallenge(source SourceConfig, raw []byte, challenge bootprotocol.InitialPrebootChallenge) error {
	var runtime RuntimeDocument
	if source.CompactBoot == nil || challenge.Validate() != nil || len(raw) == 0 || len(raw) > 64<<10 ||
		json.Unmarshal(raw, &runtime) != nil || runtime.ProtocolVersion != 3 {
		return fmt.Errorf("compact Guest needs the original immutable v3 startup")
	}
	p := source.CompactBoot
	bound, err := runtime.Source()
	if err != nil || !reflect.DeepEqual(bound, source) || challenge.RuntimeSHA256 != physicalDigest(raw) || challenge.ResourceSHA256 != runtime.SourceSHA256 ||
		challenge.ConfigSecretUID != runtime.ConfigSecretUID || challenge.Identity.VMUID != source.Config.VMUID ||
		challenge.Identity.Incarnation != runtime.Incarnation || challenge.KernelBuildSHA256 != p.KernelSHA256 ||
		challenge.OriginalBase != p.MemoryBytes || challenge.BusinessMinimum != p.MemoryBytes || challenge.Maximum != p.MemoryBytes {
		return fmt.Errorf("compact Guest challenge and original source differ")
	}
	return nil
}

func runCompactGuestPhysical(ctx context.Context, stream io.ReadWriter, source SourceConfig, raw []byte,
	challenge bootprotocol.InitialPrebootChallenge, recoverOriginal bool) error {
	if err := compactGuestPhysicalChallenge(source, raw, challenge); err != nil {
		return err
	}
	var g *Guard
	var err error
	if recoverOriginal {
		g, err = Open(source.Config)
	} else {
		g, err = initialGuestProvisionInputs(source, raw)
	}
	if err != nil {
		return err
	}
	kernel, ok := g.kernel.(*linuxKernel)
	if !ok {
		return ErrUnknown
	}
	state, err := lockState(ctx, source.Config.StateDir)
	if err != nil {
		return err
	}
	defer func() {
		if state != nil {
			state.close()
		}
	}()
	r, err := state.load()
	if err != nil || (r != nil && (!recoverOriginal || r.Bootstrap == nil || !r.Bootstrap.Applied ||
		!r.Bootstrap.SystemPlacementObserved || r.Birth != nil || r.Original != nil || r.Held != nil ||
		sameBootstrapSource(source, r.Bootstrap.Original) != nil)) {
		return fmt.Errorf("%w: compact physical witness needs the original empty Guard", ErrUnknown)
	}
	actualSource, readback, err := runtimeSource()
	if err != nil || actualSource.CompactBoot == nil || !bytes.Equal(raw, readback) {
		return fmt.Errorf("compact original Guest runtime changed")
	}
	id, err := kernel.Identity()
	if err != nil {
		return err
	}
	actual, err := kernel.ReadBounds(id, source.Limits)
	if err != nil {
		return fmt.Errorf("read original compact Guest PG bounds at %s: %w", kernelBoundsSource(err), err)
	}
	if actual.CgroupPopulated {
		return fmt.Errorf("compact original Guest PG cgroup is already populated")
	}
	total, err := source.Limits.TotalUpperBytes()
	if err != nil || total > uint64(actual.GuestMemTotalBytes) {
		return fmt.Errorf("compact Guard budget exceeds actual original Guest usable memory")
	}
	if err := prepareCompactKernelRoles(ctx, state, source, raw, id, recoverOriginal); err != nil {
		return err
	}
	first, err := readCompactGuestPhysical(id, *source.CompactBoot, uint64(actual.GuestMemTotalBytes))
	if err != nil {
		return err
	}
	again, err := readCompactGuestPhysical(id, *source.CompactBoot, uint64(actual.GuestMemTotalBytes))
	if err != nil || !compactSamePhysical(first, again) {
		return fmt.Errorf("compact physical Guest changed during original readback")
	}
	facts, err := compactGuestPhysicalProjection(first)
	if err != nil {
		return err
	}
	receipt := bootprotocol.CompactGuestPhysicalReceipt{ProtocolVersion: 1, Scope: bootprotocol.CompactGuestPhysicalScope,
		Challenge: challenge, GuestBootID: id.GuestBootID, KernelNotesSHA256: first.ObservedNotesSHA256,
		PhysicalSHA256: physicalDigest(facts), GuestUsableBytes: control.Uint64(first.UsableMemoryBytes)}
	if err := receipt.MatchChallenge(challenge); err != nil {
		return err
	}
	witness, err := json.Marshal(struct {
		Receipt bootprotocol.CompactGuestPhysicalReceipt `json:"receipt"`
		Facts   json.RawMessage                          `json:"facts"`
	}{receipt, facts})
	if err != nil {
		return err
	}
	if err := persistCompactPhysicalStage(state, compactGuestPhysicalStateName, witness, recoverOriginal); err != nil {
		return err
	}
	if err := bootprotocol.WriteCompactGuestPhysicalReceipt(stream, receipt); err != nil {
		return fmt.Errorf("%w: original Compact Guest physical receipt delivery", ErrUnknown)
	}
	commit, err := bootprotocol.ReadCompactHostPhysicalCommit(stream)
	if err != nil || commit.MatchReceipt(receipt) != nil {
		return fmt.Errorf("%w: original Compact Host physical commit", ErrUnknown)
	}
	commitRaw, err := json.Marshal(commit)
	if err != nil {
		return err
	}
	if err := persistCompactPhysicalStage(state, compactGuestPhysicalCommitName, commitRaw, recoverOriginal); err != nil {
		return err
	}
	if err := prepareCompactRoleCgroups(ctx, state, kernel, raw, source.Limits, first, receipt, recoverOriginal); err != nil {
		return err
	}
	// ProvisionGuest takes the same original Guard lock. The complete role
	// journal is already durable before handing that lock to bootstrap.
	state.close()
	state = nil
	if !recoverOriginal {
		if _, err := ProvisionGuest(ctx); err != nil {
			return err
		}
	}
	bootstrap, err := compactGuestRootBootstrap(ctx, g, kernel, source, raw, receipt, recoverOriginal)
	if err != nil {
		return err
	}
	if err := CheckGuest(ctx); err != nil {
		return err
	}
	if err := trustedControllerImageContract(); err != nil {
		return err
	}
	native, pg, err := readNativeBirthOriginalSource()
	if err != nil {
		return err
	}
	pg.Close()
	if !reflect.DeepEqual(native.resource, source) || validateNativeArrayHelperPolicy(native.binding.Policy, true) != nil {
		return fmt.Errorf("compact original Compute and array build contract differs")
	}
	if err := bootprotocol.WriteCompactGuestRootBootstrap(stream, bootstrap); err != nil {
		return fmt.Errorf("%w: Compact original Root bootstrap receipt delivery", ErrUnknown)
	}
	return nil
}

func compactGuestRootBootstrap(ctx context.Context, g *Guard, kernel *linuxKernel, source SourceConfig,
	raw []byte, receipt bootprotocol.CompactGuestPhysicalReceipt, recoverOriginal bool) (bootprotocol.CompactGuestRootBootstrap, error) {
	var result bootprotocol.CompactGuestRootBootstrap
	err := g.withRecord(ctx, func(r *record, state *lockedState) error {
		if r.Bootstrap == nil || !r.Bootstrap.Applied || !r.Bootstrap.SystemPlacementObserved ||
			r.Floor != source.IssuerEpoch || r.Birth != nil || r.Original != nil || r.Held != nil ||
			sameBootstrapSource(source, r.Bootstrap.Original) != nil {
			return fmt.Errorf("%w: compact original closed Root bootstrap unavailable", ErrUnknown)
		}
		actual, err := kernel.ReadBounds(r.Identity, source.Limits)
		if err != nil || bootstrapMatches(actual, r.Identity, source.Limits) != nil ||
			actual.systemPlacementMatches(source.Limits.SystemMemoryMaxBytes) != nil {
			return fmt.Errorf("%w: compact Root initial hard bounds or System placement changed", ErrUnknown)
		}
		guest, err := readCompactGuestPhysical(r.Identity, *source.CompactBoot, uint64(actual.GuestMemTotalBytes))
		if err != nil {
			return err
		}
		record, err := readOriginalCompactPhysicalWitness(state, raw, guest)
		if err != nil || record != receipt {
			return fmt.Errorf("%w: compact Root does not match original physical witness", ErrUnknown)
		}
		roles, err := readOriginalCompactRoleCgroups(state, kernel, raw, r.Identity, receipt.PhysicalSHA256, source.Limits)
		if err != nil || splitEmpty(roles) != nil {
			return fmt.Errorf("%w: compact Root original leaves are not empty and confirmed", ErrUnknown)
		}
		roleRaw, exists, err := state.readPhysicalFile(compactRoleCompleteName)
		if err != nil || !exists {
			return fmt.Errorf("%w: compact Root original role completion unavailable", ErrUnknown)
		}
		bootRaw, err := json.Marshal(r.Bootstrap.Original)
		if err != nil {
			return err
		}
		sha, err := receipt.SHA256()
		if err != nil {
			return err
		}
		candidate := bootprotocol.CompactGuestRootBootstrap{ProtocolVersion: 1, Scope: bootprotocol.CompactGuestRootBootstrapScope,
			PhysicalReceiptSHA256: sha, ResourceBootstrapSHA: physicalDigest(bootRaw), RoleCompletionSHA: physicalDigest(roleRaw)}
		canonical, err := json.Marshal(candidate)
		if err != nil {
			return err
		}
		if err := persistCompactPhysicalStage(state, compactGuestRootBootstrapName, canonical, recoverOriginal); err != nil {
			return err
		}
		result = candidate
		return nil
	})
	return result, err
}

func readOriginalCompactPhysicalWitness(state *lockedState, runtime []byte, guest CompactGuestStartup) (bootprotocol.CompactGuestPhysicalReceipt, error) {
	receipt, facts, err := readCommittedCompactPhysicalWitness(state, runtime, guest.Identity, guest.ObservedNotesSHA256)
	if err != nil {
		return receipt, err
	}
	projected, err := compactGuestPhysicalProjection(guest)
	if err != nil || !bytes.Equal(facts, projected) {
		return bootprotocol.CompactGuestPhysicalReceipt{}, fmt.Errorf("%w: compact original Guest physical source changed", ErrUnknown)
	}
	return receipt, nil
}

func readCommittedCompactPhysicalWitness(state *lockedState, runtime []byte, id Identity,
	kernelNotesSHA string) (bootprotocol.CompactGuestPhysicalReceipt, json.RawMessage, error) {
	var zero bootprotocol.CompactGuestPhysicalReceipt
	raw, present, err := state.readPhysicalFile(compactGuestPhysicalStateName)
	if err != nil || !present {
		return zero, nil, fmt.Errorf("%w: original compact Guest physical witness unavailable", ErrUnknown)
	}
	var witness struct {
		Receipt bootprotocol.CompactGuestPhysicalReceipt `json:"receipt"`
		Facts   json.RawMessage                          `json:"facts"`
	}
	if control.UnmarshalObject(raw, &witness) != nil || witness.Receipt.Challenge.RuntimeSHA256 != physicalDigest(runtime) ||
		witness.Receipt.Challenge.Identity.VMUID != id.VMUID || witness.Receipt.GuestBootID != id.GuestBootID ||
		witness.Receipt.KernelNotesSHA256 != kernelNotesSHA || physicalDigest(witness.Facts) != witness.Receipt.PhysicalSHA256 {
		return zero, nil, fmt.Errorf("%w: original compact Guest physical witness differs", ErrUnknown)
	}
	raw, present, err = state.readPhysicalFile(compactGuestPhysicalCommitName)
	var commit bootprotocol.CompactHostPhysicalCommit
	if err != nil || !present || json.Unmarshal(raw, &commit) != nil || commit.MatchReceipt(witness.Receipt) != nil {
		return zero, nil, fmt.Errorf("%w: original compact Host confirmation unavailable", ErrUnknown)
	}
	return witness.Receipt, witness.Facts, nil
}

func readOriginalCompactRootBootstrap(state *lockedState, original BootstrapCommand,
	receipt bootprotocol.CompactGuestPhysicalReceipt) (bootprotocol.CompactGuestRootBootstrap, error) {
	var result bootprotocol.CompactGuestRootBootstrap
	raw, present, err := state.readPhysicalFile(compactGuestRootBootstrapName)
	if err != nil || !present || json.Unmarshal(raw, &result) != nil || result.MatchPhysical(receipt) != nil {
		return bootprotocol.CompactGuestRootBootstrap{}, fmt.Errorf("%w: original Compact Root bootstrap proof unavailable", ErrUnknown)
	}
	roleRaw, present, err := state.readPhysicalFile(compactRoleCompleteName)
	if err != nil || !present || physicalDigest(roleRaw) != result.RoleCompletionSHA {
		return bootprotocol.CompactGuestRootBootstrap{}, fmt.Errorf("%w: original Compact role proof differs", ErrUnknown)
	}
	bootRaw, err := json.Marshal(original)
	if err != nil || physicalDigest(bootRaw) != result.ResourceBootstrapSHA {
		return bootprotocol.CompactGuestRootBootstrap{}, fmt.Errorf("%w: original Compact Resource bootstrap differs", ErrUnknown)
	}
	return result, nil
}

func persistCompactPhysicalStage(state *lockedState, name string, witness []byte, recoverOriginal bool) error {
	previous, hasPrevious, err := state.readPhysicalFile(name)
	if err != nil {
		return err
	}
	if recoverOriginal {
		if !hasPrevious || !bytes.Equal(previous, witness) {
			return fmt.Errorf("%w: missing original Compact Guest physical witness", ErrUnknown)
		}
		return state.syncPhysicalFile(name)
	}
	if hasPrevious {
		return fmt.Errorf("%w: compact physical witness already exists", ErrUnknown)
	}
	return state.createPhysicalFile(name, witness)
}

func compactSamePhysical(a, b CompactGuestStartup) bool {
	return a.Identity == b.Identity && a.Kernel == b.Kernel &&
		a.ObservedNotesSHA256 == b.ObservedNotesSHA256 && a.KernelCommandLine == b.KernelCommandLine &&
		a.PageBytes == b.PageBytes && a.ManagedNonmovable == b.ManagedNonmovable &&
		a.ManagedMovable == b.ManagedMovable && a.UsableMemoryBytes == b.UsableMemoryBytes &&
		a.PossibleCPUs == b.PossibleCPUs && a.Physical == b.Physical
}
