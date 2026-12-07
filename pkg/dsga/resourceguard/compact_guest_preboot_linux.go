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
	defer state.close()
	r, err := state.load()
	if err != nil || r != nil {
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
	if err != nil || actual.CgroupPopulated {
		return fmt.Errorf("compact original Guest PG cgroup is unavailable or already populated")
	}
	total, err := source.Limits.TotalUpperBytes()
	if err != nil || total > uint64(actual.GuestMemTotalBytes) {
		return fmt.Errorf("compact Guard budget exceeds actual original Guest usable memory")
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
	return fmt.Errorf("%w: compact role cgroups await original workload admission", ErrUnknown)
}

func readOriginalCompactPhysicalWitness(state *lockedState, runtime []byte, guest CompactGuestStartup) (bootprotocol.CompactGuestPhysicalReceipt, error) {
	var zero bootprotocol.CompactGuestPhysicalReceipt
	raw, present, err := state.readPhysicalFile(compactGuestPhysicalStateName)
	if err != nil || !present {
		return zero, fmt.Errorf("%w: original compact Guest physical witness unavailable", ErrUnknown)
	}
	var witness struct {
		Receipt bootprotocol.CompactGuestPhysicalReceipt `json:"receipt"`
		Facts   json.RawMessage                          `json:"facts"`
	}
	if control.UnmarshalObject(raw, &witness) != nil || witness.Receipt.Challenge.RuntimeSHA256 != physicalDigest(runtime) ||
		witness.Receipt.GuestBootID != guest.Identity.GuestBootID || witness.Receipt.KernelNotesSHA256 != guest.ObservedNotesSHA256 ||
		physicalDigest(witness.Facts) != witness.Receipt.PhysicalSHA256 {
		return zero, fmt.Errorf("%w: original compact Guest physical witness differs", ErrUnknown)
	}
	projected, err := compactGuestPhysicalProjection(guest)
	if err != nil || !bytes.Equal(witness.Facts, projected) {
		return zero, fmt.Errorf("%w: compact original Guest physical source changed", ErrUnknown)
	}
	raw, present, err = state.readPhysicalFile(compactGuestPhysicalCommitName)
	var commit bootprotocol.CompactHostPhysicalCommit
	if err != nil || !present || json.Unmarshal(raw, &commit) != nil || commit.MatchReceipt(witness.Receipt) != nil {
		return zero, fmt.Errorf("%w: original compact Host confirmation unavailable", ErrUnknown)
	}
	return witness.Receipt, nil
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
