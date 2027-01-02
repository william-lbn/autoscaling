//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

const compactHostCompletionName = "initial-compact-host.complete.json"

func validateCompactBootstrapPublication(birth Birth, ref budget.ObjectRef, proof InitialBootstrapPublication) (compactInitialHostObservation, error) {
	var observed compactInitialHostObservation
	if birth.ProtocolVersion != 2 || birth.InitialMode == nil || !birth.InitialMode.FixedMemory ||
		birth.InitialMode.validate(birth.Identity) != nil || ref.Validate() != nil ||
		proof.ProtocolVersion != 3 || proof.Scope != compactRunnerPublicationScope ||
		proof.Compact == nil || len(proof.CompletedEntryJSON) == 0 || len(proof.CompletedEntryJSON) > 16384 ||
		proof.Completion != (bootprotocol.InitialCompletion{}) {
		return observed, fmt.Errorf("original fixed Runner completion envelope differs")
	}
	var entry initialBootEntry
	if control.UnmarshalObject(proof.CompletedEntryJSON, &entry) != nil ||
		!bytes.Equal(initialBootCanonical(entry), proof.CompletedEntryJSON) || entry.ProtocolVersion != 2 ||
		entry.Scope != initialBootScope || entry.Sequence != 2 || entry.Stage != "base_observed" ||
		entry.Source.validate() != nil || !initialSourceMatchesMode(entry.Source, birth, ref) ||
		entry.SourceSHA256 != initialBootSHA(initialBootCanonical(entry.Source)) || !initialBootNonce(entry.Nonce) ||
		!digestValid(entry.PreviousSHA256) || control.UnmarshalObject(entry.Evidence, &observed) != nil ||
		!bytes.Equal(initialBootCanonicalEvidence(observed), entry.Evidence) {
		return compactInitialHostObservation{}, fmt.Errorf("original fixed Runner completion source differs")
	}
	source := entry.Source
	challenge := proof.Compact.Physical.Challenge
	if challenge.SourceSHA256 != entry.SourceSHA256 || challenge.HostStageSHA256 != initialBootSHA(proof.CompletedEntryJSON) ||
		challenge.Nonce != entry.Nonce || challenge.Identity != bootprotocol.RunnerIdentity(source.Identity) ||
		challenge.RuntimeSHA256 != source.RuntimeSHA256 || challenge.ResourceSHA256 != source.ResourceSHA256 ||
		challenge.ConfigSecretUID != source.ConfigSecretUID || challenge.KernelBuildSHA256 != source.KernelBuildSHA256 ||
		challenge.OriginalBase != source.OriginalBase || proof.Compact.Root.MatchPhysical(proof.Compact.Physical) != nil {
		return compactInitialHostObservation{}, fmt.Errorf("original compact Guest Root acknowledgement differs")
	}
	build := resourceguard.CompactKernelForPolicy(source.CompactBoot)
	if build.KernelNotesSHA256 == "" || proof.Compact.Physical.KernelNotesSHA256 != build.KernelNotesSHA256 {
		return compactInitialHostObservation{}, fmt.Errorf("original compact Guest kernel notes differ")
	}
	if observed.Hardware.MaximumVCPUs != 1 || observed.Hardware.SMPArgument != source.SMPArgument ||
		observed.Hardware.CPUInventorySHA256 != initialBootSHA(observed.CPUs) {
		return compactInitialHostObservation{}, fmt.Errorf("original compact Host CPU inventory differs from the persisted QMP reply")
	}
	if !digestValid(observed.Hardware.PeripheralInventorySHA256) || !digestValid(observed.Hardware.UnattachedInventorySHA256) {
		return compactInitialHostObservation{}, fmt.Errorf("original compact peripheral inventory digest missing or invalid")
	}
	if _, err := compactCgroupPath("0::" + observed.CgroupPath); err != nil {
		return compactInitialHostObservation{}, err
	}
	if err := source.CompactBoot.MatchHost(challenge, observed.Memory, observed.CPUs, observed.CPUQuota); err != nil {
		return compactInitialHostObservation{}, err
	}
	return observed, nil
}

// InspectCompactOriginal is used by the qualification collector only after
// Reader.Inspect authenticates the Runner's original Owner, Lease and Pod.
func (p InitialBootstrapPublication) InspectCompactOriginal(birth Birth, ref budget.ObjectRef) (
	bootprotocol.FixedMemoryQMPInputs, json.RawMessage, string, CompactBootstrapPublication, error) {
	observed, err := validateCompactBootstrapPublication(birth, ref, p)
	if err != nil {
		return bootprotocol.FixedMemoryQMPInputs{}, nil, "", CompactBootstrapPublication{}, err
	}
	return observed.Memory, observed.CPUs, observed.CPUQuota, *p.Compact, nil
}

// MatchCompactHost preserves the original Host binding after the placement
// journal acquires ordinary workload state.
func (p InitialBootstrapPublication) MatchCompactHost(birth Birth, ref budget.ObjectRef, current hostguard.Model) error {
	if _, err := validateCompactBootstrapPublication(birth, ref, p); err != nil {
		return err
	}
	var entry initialBootEntry
	if err := control.UnmarshalObject(p.CompletedEntryJSON, &entry); err != nil {
		return err
	}
	source := entry.Source
	if current.Binding != source.HostBinding || current.Origin != source.HostOrigin || current.Profile == nil ||
		current.Profile.ID != source.HostProfile || current.Profile.CPUAccountingVersion != hostguard.CPUAccountingVersion {
		return fmt.Errorf("qualified Compact Host differs from original Runner reservation")
	}
	placement, err := current.Placement(source.Identity.RunnerPodUID)
	if err != nil || placement.CPUAccountingVersion != hostguard.CPUAccountingVersion ||
		placement.CommittedCPUMillicores < control.Uint64(source.CompactBoot.CPUMillicores) ||
		placement.MemoryBytes != source.ReservedBytes || placement.HostOverheadBytes != source.HostOverheadBytes ||
		placement.VMUID != source.Identity.VMUID {
		return fmt.Errorf("qualified Compact placement differs from original Runner reservation")
	}
	return nil
}

// A single lifecycle owns one immutable boot baseline. Retain only the
// validated original and its canonical bytes, never a live CPU entitlement,
// a QMP result from a later tick, a file handle or an authorization.
type compactBaseline struct {
	original verifiedCompletion
	cgroup   string
	hardware initialBootHardware
	files    [3]struct {
		name string
		raw  []byte
	}
}

func (l *linuxInitialLifecycle) compactProof(b Birth, ref budget.ObjectRef, p InitialBootstrapPublication) (*compactBaseline, error) {
	if v := l.compactOriginal.Load(); v != nil && v.original.same(b, ref, p) {
		return v, nil
	}
	frozen, err := validateCompactBootstrapPublication(b, ref, p)
	if err != nil {
		return nil, err
	}
	p.CompletedEntryJSON = bytes.Clone(p.CompletedEntryJSON)
	compact := *p.Compact
	p.Compact = &compact
	v := &compactBaseline{
		original: verifiedCompletion{birth: retainedBirth(b), ref: ref, proof: p},
		cgroup:   frozen.CgroupPath,
		hardware: frozen.Hardware,
	}
	v.files[0].name, v.files[0].raw = compactHostPhysicalReceiptName, initialBootCanonical(compact.Physical)
	v.files[1].name, v.files[1].raw = compactHostRootBootstrapName, initialBootCanonical(compact.Root)
	v.files[2].name, v.files[2].raw = compactHostCompletionName, initialBootCanonical(p)
	return v, nil
}

func (l *linuxInitialLifecycle) confirmCompact(state *lockedState, b Birth, ref budget.ObjectRef, p InitialBootstrapPublication) error {
	v, err := l.compactProof(b, ref, p)
	if err != nil {
		return err
	}
	// Even on a hit, reopen the three originals and check every byte.
	for _, witness := range v.files {
		got, err := initialBootReadFile(state, witness.name)
		if err != nil || len(witness.raw) == 0 || !bytes.Equal(got, witness.raw) {
			return fmt.Errorf("original compact completion file changed: %s", witness.name)
		}
	}
	l.compactOriginal.CompareAndSwap(nil, v)
	return nil
}

func (l *linuxInitialLifecycle) compactGateLocked(state *lockedState, proof *InitialBootstrapPublication) error {
	return l.confirmCompact(state, l.r.birth, l.r.engine.binding, *proof)
}

func (l *linuxInitialLifecycle) readCurrentCompact(ctx context.Context, source initialBootSource, process *initialBootProcess) (Observation, error) {
	l.mu.Lock()
	ready := l.ready
	l.mu.Unlock()
	if ready == nil || ready.Compact == nil {
		return Observation{}, errInitialBootUnavailable
	}
	proof := ready.Compact.Physical.Challenge
	live, err := bandwidthForRead(ctx, source.Identity)
	if err != nil {
		return Observation{}, err
	}
	current, err := l.readCompactHostQMP(ctx, source, process, proof, live)
	if err != nil {
		return Observation{}, err
	}
	frozen, err := l.compactProof(l.r.birth, l.r.engine.binding, *ready)
	if err != nil {
		return Observation{}, fmt.Errorf("original compact boot proof invalid: %w", err)
	}
	if frozen.cgroup != current.CgroupPath || frozen.hardware != current.Hardware {
		return Observation{}, fmt.Errorf("live compact QEMU source changed since original Root bootstrap")
	}
	if live != nil && !live.valid(source.Identity) {
		return Observation{}, fmt.Errorf("compact CPU journal invalidated before publication")
	}
	return Observation{source.OriginalBase, source.OriginalBase}, nil
}
