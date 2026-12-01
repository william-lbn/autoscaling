//go:build linux && amd64

package resourceguard

import (
	"context"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

func (g *Guard) guestHugeQualificationRootLocked(ctx context.Context, s *lockedState, r *record, v View) (*GuestHugeQualificationRoot, error) {
	if r.Birth == nil || r.Bootstrap == nil || r.Bootstrap.GuestPagePool == nil || v.Actual.HugeArrayPools == nil {
		return nil, ErrUnknown
	}
	before, e := normalQuotaReadStateWitness(s, r)
	if e != nil {
		return nil, e
	}
	out := GuestHugeQualificationRoot{Birth: *r.Birth, IssuerFloorEpoch: r.Floor, BudgetCommitmentID: r.Bootstrap.Original.BudgetCommitmentID, RootRecordSHA256: before.SHA256, Actual: *v.Actual.HugeArrayPools}
	var stage *GuestPagePoolStageEvidence
	if r.NormalSplitQuota != nil {
		idle, e := g.observeMigrationIdleLocked(ctx, s, r, (*Guard).migrationIdleArrayLocked)
		if e != nil {
			return nil, e
		}
		if idle.GuestPagePoolStage == nil || idle.RootRecordSHA256 != before.SHA256 || idle.matchHugeView(v) != nil {
			return nil, ErrUnknown
		}
		out.Phase, out.BudgetCommitmentID, out.QuotaJournalSHA256 = "settled_quota", idle.BudgetCommitmentID, idle.QuotaJournalSHA256
		out.PGBootID, out.MappingGeneration = idle.PGBootID, idle.ArrayMappingGeneration
		out.ArrayRegistrySHA256, out.NativePolicySHA256, out.ResourceSourceSHA256 = idle.ArrayRegistrySHA256, idle.NativePolicySHA256, idle.ResourceSourceSHA256
		out.HugeCgroupJournalSHA256, stage = idle.HugeCgroupJournalSHA256, idle.GuestPagePoolStage
	} else {
		keys, e := normalSplitQuotaKeys(s)
		if e != nil || len(keys) != 0 || r.Original != nil || r.Held != nil || r.Cancelled != nil {
			return nil, fmt.Errorf("B3 bootstrap has unknown quota history: %w", ErrUnknown)
		}
		if e = g.rejectArrayPendingLocked(s, r); e != nil {
			return nil, e
		}
		if e = g.kernel.VerifyProcess(*r.Birth); e != nil {
			return nil, e
		}
		st, e := g.guestPagePoolStageFreshLocked(ctx, s, r)
		if e != nil {
			return nil, e
		}
		stage = &st
		out.HugeCgroupJournalSHA256, e = g.migrationIdleHugeLocked(s, r, stage)
		if e != nil {
			return nil, e
		}
		array, e := g.migrationIdleArrayLocked(s, r)
		if e != nil {
			return nil, e
		}
		out.Phase = "original_bootstrap"
		out.PGBootID, out.MappingGeneration = control.Uint64(array.PGBoot), control.Uint64(array.MappingGeneration)
		out.ArrayRegistrySHA256, out.NativePolicySHA256, out.ResourceSourceSHA256 = array.RegistrySHA, array.NativePolicySHA, array.ResourceSourceSHA
	}
	stableStage := *stage
	stableStage.Actual = Evidence{}
	raw, e := json.Marshal(stableStage)
	if e != nil {
		return nil, e
	}
	out.OriginalPoolStageSHA256 = physicalDigest(raw)
	after, e := normalQuotaReadStateWitness(s, r)
	if e != nil || before != after {
		return nil, ErrUnknown
	}
	if e = g.kernel.VerifyProcess(*r.Birth); e != nil {
		return nil, e
	}
	return &out, ctx.Err()
}
