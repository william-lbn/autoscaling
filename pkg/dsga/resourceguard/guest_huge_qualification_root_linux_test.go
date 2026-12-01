//go:build linux && amd64

package resourceguard

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestGuestHugeQualificationRequiresSameRootPoolAndPG(t *testing.T) {
	a := qualificationArtifactUnit(t)
	var f normalInflightSourceFacts
	require.NoError(t, json.Unmarshal(a.CurrentFacts, &f))
	b, err := LookupPhysicalKernelBuild(GuestHugePhysicalKernelProfileID)
	require.NoError(t, err)
	f.Build = b
	f.Physical.KernelRelease, f.Physical.KernelNotesSHA256 = b.KernelRelease, b.KernelNotesSHA256
	a.OriginalPhysical = f.Physical
	a.CurrentLimits.HugePools = []HugePool{{2048, 4}}
	f.HugeStatesZero = false
	line := "1 4 2 0 0 0 2 0 0 2 0 0"
	f.GuestHugeHstates = []guestHugeInflightHstate{{2048, line}}
	a.CurrentFacts, err = json.Marshal(f)
	require.NoError(t, err)
	a.ProtocolVersion, a.Scope = 3, guestHugeQualificationScope
	const cap = 4 * (2 << 20)
	h := HugeArrayHstateEvidence{PageSizeKB: 2048, MaxBytes: cap, ReservedMaxBytes: cap, CurrentBytes: 2 << 20, ReservedCurrentBytes: 2 << 20}
	require.NoError(t, decodeHugeMigrationPool(line, &h))
	hash := a.RuntimeDocumentSHA256
	_, idle := migrationIdleHandoff(t)
	birth := idle.Birth
	birth.Identity = a.Identity
	a.GuestHugeRoot = &GuestHugeQualificationRoot{
		Phase: "original_bootstrap", Birth: birth, PGBootID: 1, MappingGeneration: 1, IssuerFloorEpoch: idle.IssuerFloorEpoch, BudgetCommitmentID: idle.BudgetCommitmentID,
		OriginalHostReferenceSHA256: hash, RootRecordSHA256: hash, ArrayRegistrySHA256: hash, NativePolicySHA256: hash, ResourceSourceSHA256: a.ResourceSourceSHA256, HugeCgroupJournalSHA256: hash, OriginalPoolStageSHA256: hash,
		Actual: HugeArrayPoolsEvidence{ProtocolVersion: 1, PolicySHA256: hash, CgroupDevice: a.Identity.CgroupDevice, CgroupInode: a.Identity.CgroupInode, PostgresGID: 70, Pools: []HugeArrayHstateEvidence{h}},
	}
	require.NoError(t, a.Validate())
	a.GuestHugeRoot.QuotaJournalSHA256 = hash
	require.Error(t, a.Validate())
	a.GuestHugeRoot.Phase = "settled_quota"
	require.NoError(t, a.Validate())
	a.GuestHugeRoot.Actual.Pools[0].Migration.Returned--
	require.Error(t, a.Validate())
	a.GuestHugeRoot = nil
	require.Error(t, a.Validate())
}
