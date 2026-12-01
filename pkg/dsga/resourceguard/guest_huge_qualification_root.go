package resourceguard

import (
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"reflect"
)

const guestHugeQualificationScope = "neon-dsga-original-guest-hugetlb-qualification-artifact-v3"

// A bootstrap-only PG has a real initial array registry but no quota-command
// WAL. Keep that case distinguishable from a settled later quota command.
type GuestHugeQualificationRoot struct {
	OriginalHostReferenceSHA256 string                 `json:"original_host_reference_sha256"`
	Phase                       string                 `json:"phase"`
	Birth                       ProcessIdentity        `json:"birth"`
	PGBootID                    control.Uint64         `json:"pg_boot_id"`
	MappingGeneration           control.Uint64         `json:"mapping_generation"`
	IssuerFloorEpoch            control.Uint64         `json:"issuer_floor_epoch"`
	BudgetCommitmentID          string                 `json:"budget_commitment_id"`
	RootRecordSHA256            string                 `json:"root_record_sha256"`
	QuotaJournalSHA256          string                 `json:"quota_journal_sha256,omitempty"`
	ArrayRegistrySHA256         string                 `json:"array_registry_sha256"`
	NativePolicySHA256          string                 `json:"native_policy_sha256"`
	ResourceSourceSHA256        string                 `json:"resource_source_sha256"`
	HugeCgroupJournalSHA256     string                 `json:"huge_cgroup_journal_sha256"`
	OriginalPoolStageSHA256     string                 `json:"original_pool_stage_sha256"`
	Actual                      HugeArrayPoolsEvidence `json:"actual"`
}

func (h GuestHugeQualificationRoot) validate(a GuestQualificationArtifact, f normalInflightSourceFacts) error {
	if !f.Build.HugeMigrationPoolOnly() || h.Birth.Validate() != nil || h.Birth.Identity != a.Identity ||
		h.PGBootID == 0 || h.MappingGeneration == 0 || validateResourceContext(a.Identity, h.IssuerFloorEpoch, h.BudgetCommitmentID) != nil ||
		h.NativePolicySHA256 != h.Actual.PolicySHA256 || h.ResourceSourceSHA256 != a.ResourceSourceSHA256 || h.Actual.validateFor(a.Identity, a.CurrentLimits) != nil {
		return fmt.Errorf("B3 Root, PG or cgroup identity differs")
	}
	switch h.Phase {
	case "original_bootstrap":
		if h.QuotaJournalSHA256 != "" {
			return fmt.Errorf("unexpected quota history at birth")
		}
	case "settled_quota":
		if !physicalDigestValid(h.QuotaJournalSHA256) {
			return fmt.Errorf("original quota history missing")
		}
	default:
		return fmt.Errorf("unknown B3 Root phase")
	}
	for _, digest := range []string{h.OriginalHostReferenceSHA256, h.RootRecordSHA256, h.ArrayRegistrySHA256, h.NativePolicySHA256, h.ResourceSourceSHA256, h.HugeCgroupJournalSHA256, h.OriginalPoolStageSHA256} {
		if !physicalDigestValid(digest) {
			return fmt.Errorf("missing original B3 Root witness")
		}
	}
	if err := f.matchOriginalGuestHugeLimits(a.CurrentLimits); err != nil {
		return err
	}
	for i, state := range f.GuestHugeHstates {
		actual := h.Actual.Pools[i]
		k := HugeArrayHstateEvidence{PageSizeKB: state.PageSizeKB}
		if decodeHugeMigrationPool(state.PoolABI, &k) != nil || k.Migration != actual.Migration ||
			k.PoolPages != actual.PoolPages || k.FreePages != actual.FreePages || k.ReservedPages != actual.ReservedPages || k.SurplusPages != actual.SurplusPages {
			return fmt.Errorf("B3 kernel and Root migration samples differ")
		}
	}
	return nil
}

func (h GuestHugeQualificationRoot) matchView(v View) error {
	budget := v.Bootstrap.BudgetCommitmentID
	if v.Held != nil {
		budget = v.Held.BudgetCommitmentID
	}
	if v.Birth == nil || *v.Birth != h.Birth || v.IssuerFloorEpoch != h.IssuerFloorEpoch || budget != h.BudgetCommitmentID ||
		!reflect.DeepEqual(&h.Actual, v.Actual.HugeArrayPools) {
		return fmt.Errorf("B3 original Root observation changed")
	}
	if h.Phase == "original_bootstrap" {
		if v.Original != nil || v.Held != nil || v.Cancelled != nil || v.GuestHugeReadback != nil {
			return fmt.Errorf("B3 birth contains later quota history")
		}
	} else if v.GuestHugeReadback != nil {
		r := v.GuestHugeReadback
		if r.RootRecordSHA256 != h.RootRecordSHA256 || r.QuotaJournalSHA256 != h.QuotaJournalSHA256 || r.ArrayRegistrySHA256 != h.ArrayRegistrySHA256 || r.PGBootID != h.PGBootID || r.ArrayMappingGeneration != h.MappingGeneration || r.NativePolicySHA256 != h.NativePolicySHA256 || r.HugeCgroupJournalSHA256 != h.HugeCgroupJournalSHA256 {
			return fmt.Errorf("B3 pinned original quota history changed")
		}
	}
	return nil
}
