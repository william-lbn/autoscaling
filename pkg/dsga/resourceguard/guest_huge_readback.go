package resourceguard

import (
	"encoding/json"
	"fmt"
	"reflect"
)

// Original root constraints and durability for the Guest Huge domain only.
// This is valid while the original PG is idle, with no pending pool or mapper.
// It does not represent Linux qualification, reusable capacity or Host settlement.
func (v View) GuestHugeSourceSHA() (string, error) {
	if v.GuestHugeReadback == nil || v.Validate() != nil {
		return "", fmt.Errorf("original HugeTLB Guest source is unconfirmed")
	}
	a := *v.GuestHugeReadback
	for _, h := range a.Actual.HugeArrayPools.Pools {
		if err := h.validateMigrationPool(); err != nil || h.Migration.Inflight != 0 {
			return "", fmt.Errorf("original HugeTLB kernel migration or settlement remains unconfirmed")
		}
	}
	stage := *a.GuestPagePoolStage
	// Do not use a change of instantaneous occupancy as a persistent source
	// change, and do not include it in the signer reference.
	stage.Actual = Evidence{}
	raw, err := json.Marshal([]any{
		1, a.Identity, a.IssuerFloorEpoch, a.BudgetCommitmentID, a.ResourceRevision, a.Birth, a.RootRecordSHA256,
		a.QuotaJournalSHA256, a.ArrayRegistrySHA256, a.NativePolicySHA256, a.ResourceSourceSHA256,
		a.PGBootID, a.ArrayMappingGeneration, a.HugeCgroupJournalSHA256, a.Limits, stage,
	})
	if err != nil {
		return "", err
	}
	return physicalDigest(raw), nil
}

func (a MigrationIdleReadback) matchHugeView(v View) error {
	if a.Validate() != nil || a.GuestPagePoolStage == nil || v.Actual.HugeArrayPools == nil ||
		v.Birth == nil || a.Birth != *v.Birth || !v.BootstrapApplied || v.Original != nil && !v.Applied ||
		a.Identity != v.Identity || a.IssuerFloorEpoch != v.IssuerFloorEpoch ||
		v.Actual.HugeArrayPools.PolicySHA256 != a.NativePolicySHA256 {
		return fmt.Errorf("original live HugeTLB readback differs")
	}
	limits, budget := v.Bootstrap.Limits, v.Bootstrap.BudgetCommitmentID
	if v.Held != nil {
		limits, budget = v.Held.limits(), v.Held.BudgetCommitmentID
	}
	if a.BudgetCommitmentID != budget || !reflect.DeepEqual(a.Limits, limits) || v.Actual.matchesLimits(v.Identity, limits) != nil {
		return fmt.Errorf("original HugeTLB held budget or kernel bounds changed")
	}
	return nil
}
