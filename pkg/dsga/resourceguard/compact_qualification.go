package resourceguard

import (
	"encoding/json"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

const compactGuestQualificationScope = "neon-dsga-original-compact-guest-physical-v1"

// CompactGuestQualification is read-only evidence from the existing
// authenticated Guest Root state endpoint. Issuance also needs the original
// Host startup and the compact first-boot workload-role receipt.
type CompactGuestQualification struct {
	ProtocolVersion      uint32                                 `json:"protocol_version"`
	Scope                string                                 `json:"scope"`
	Incarnation          string                                 `json:"incarnation"`
	ConfigSecretUID      string                                 `json:"config_secret_uid"`
	RuntimeSHA256        string                                 `json:"runtime_sha256"`
	ResourceSourceSHA256 string                                 `json:"resource_source_sha256"`
	RootStateSHA256      string                                 `json:"root_state_sha256"`
	Guest                CompactGuestStartup                    `json:"guest"`
	Bootstrap            bootprotocol.CompactGuestRootBootstrap `json:"bootstrap"`
	MinimumNormalBytes   control.Uint64                         `json:"minimum_normal_bytes"`
	Outside              GuestQualificationOutside              `json:"outside"`
}

func (a CompactGuestQualification) validate() error {
	g := a.Guest
	if a.ProtocolVersion != 1 || a.Scope != compactGuestQualificationScope ||
		control.ValidateIncarnation(a.Incarnation) != nil || control.ValidateID(a.ConfigSecretUID, "compact config Secret") != nil ||
		!physicalDigestValid(a.RuntimeSHA256) || !physicalDigestValid(a.ResourceSourceSHA256) || !physicalDigestValid(a.RootStateSHA256) ||
		a.Bootstrap.Validate() != nil || g.Identity.Validate() != nil || g.Identity.SystemCgroupInode == 0 || !g.Kernel.isFixedCompact() ||
		g.ObservedNotesSHA256 != g.Kernel.KernelNotesSHA256 || g.PrivateMemoryBytes == 0 || g.ArraysMemoryBytes == 0 {
		return fmt.Errorf("original compact Guest qualification source is incomplete")
	}
	total, err := g.ConfirmedLimits.TotalUpperBytes()
	if err != nil || total > g.UsableMemoryBytes {
		return fmt.Errorf("compact qualification exceeds actual usable Guest memory")
	}
	normal, outside, err := compactGuardBudget(g.ConfirmedLimits, g)
	if err != nil || a.MinimumNormalBytes != control.Uint64(normal) || a.Outside != outside {
		return fmt.Errorf("compact qualification physical budget differs")
	}
	return nil
}

func (a *CompactGuestQualification) UnmarshalJSON(raw []byte) error {
	type plain CompactGuestQualification
	var p plain
	if err := control.UnmarshalObjectBounded(raw, &p, MaxGuestQualificationArtifactBytes, 2048); err != nil {
		return err
	}
	next := CompactGuestQualification(p)
	if err := next.validate(); err != nil {
		return err
	}
	*a = next
	return nil
}

// matchView cannot recurse through View.Validate, which also verifies this
// optional field during strict transport decoding.
func (a CompactGuestQualification) matchView(v View) error {
	if a.validate() != nil || !compactProofCandidate(&v) || a.Guest.Identity != v.Identity ||
		a.Guest.UsableMemoryBytes != uint64(v.Actual.GuestMemTotalBytes) ||
		!reflect.DeepEqual(a.Guest.ConfirmedLimits, v.Bootstrap.Limits) ||
		v.Actual.matchesLimits(v.Identity, a.Guest.ConfirmedLimits) != nil {
		return fmt.Errorf("compact Guest evidence belongs to another original Root state")
	}
	sha, err := qualificationStateSHA(v)
	if err != nil || a.RootStateSHA256 != sha {
		return fmt.Errorf("compact Guest qualification Root journal changed")
	}
	bootstrap, err := json.Marshal(v.Bootstrap)
	if err != nil || a.Bootstrap.ResourceBootstrapSHA != physicalDigest(bootstrap) {
		return fmt.Errorf("compact Guest qualification original Bootstrap changed")
	}
	return nil
}

// MatchOriginal checks both original inputs for a fixed target. The issuer
// must obtain each input over the existing authenticated Owner and Host
// channels and retain the separate compact first-boot role receipt.
func (a CompactGuestQualification) MatchOriginal(v View, runtimeJSON []byte, challenge bootprotocol.InitialPrebootChallenge,
	memory bootprotocol.FixedMemoryQMPInputs, cpuTopology json.RawMessage, cpuMax string,
	receipt bootprotocol.CompactGuestPhysicalReceipt, bootstrap bootprotocol.CompactGuestRootBootstrap) error {
	if err := a.matchView(v); err != nil {
		return err
	}
	if a.Incarnation != challenge.Identity.Incarnation || a.ConfigSecretUID != challenge.ConfigSecretUID ||
		a.RuntimeSHA256 != challenge.RuntimeSHA256 || a.ResourceSourceSHA256 != challenge.ResourceSHA256 ||
		a.Bootstrap != bootstrap || bootstrap.MatchPhysical(receipt) != nil {
		return fmt.Errorf("Guest compact qualification and original Host source differ")
	}
	return CheckCompactStartupBinding(runtimeJSON, challenge, memory, cpuTopology, cpuMax, receipt, a.Guest)
}

// Necessary conditions only. Attaching proof still requires a full fresh
// double read, matching Root state, boot identity, limits and source.
func compactProofCandidate(state *View) bool {
	return state != nil && state.Birth != nil && state.Original == nil && state.Held == nil &&
		state.BootstrapApplied && state.SystemPlacementObserved
}
