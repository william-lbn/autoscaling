//go:build linux && amd64

package resourceguard

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGuestHugeStageRequiresSameRootAndOriginalPool(t *testing.T) {
	_, idle := migrationIdleHandoff(t)
	const page = 2 << 20
	idle.Limits.HugePools = []HugePool{{PageSizeKB: 2048, Pages: 8}}
	idle.Actual.HugePools = append([]HugePool(nil), idle.Limits.HugePools...)
	idle.Actual.WholePoolUpperBytes = 8 * page
	idle.Actual.GuestMemTotalBytes += 8 * page
	idle.Actual.HugeArrayPools = &HugeArrayPoolsEvidence{
		ProtocolVersion: 1, PolicySHA256: idle.NativePolicySHA256, PostgresGID: 70,
		CgroupDevice: idle.Identity.CgroupDevice, CgroupInode: idle.Identity.CgroupInode,
		Pools: []HugeArrayHstateEvidence{{PageSizeKB: 2048, PoolPages: 8, FreePages: 4,
			MaxBytes: 8 * page, CurrentBytes: 4 * page, ReservedMaxBytes: 8 * page, ReservedCurrentBytes: 4 * page}},
	}
	hash := strings.Repeat("ab", 32)
	idle.HugeCgroupJournalSHA256 = hash
	idle.GuestPagePoolStage = &GuestPagePoolStageEvidence{
		ProtocolVersion: 1, Scope: "original-full-source-guest-pool-stage-observation-v1",
		Identity: idle.Identity, IssuerFloor: idle.IssuerFloorEpoch, RuntimeDocumentSHA256: hash,
		ResourceSourceSHA256: idle.ResourceSourceSHA256, PolicySHA256: hash, OriginalBootstrapSHA256: hash,
		EarlyZeroSHA256: hash, NormalObservedSHA256: hash, FinalObservedSHA256: hash, Actual: idle.Actual,
	}
	var err error
	idle.RootJournalSHA256, err = idle.snapshotDigest()
	require.NoError(t, err)
	require.NoError(t, idle.Validate())
	view := View{Identity: idle.Identity, IssuerFloorEpoch: idle.IssuerFloorEpoch, BootstrapApplied: true,
		Bootstrap: BootstrapCommand{BudgetCommitmentID: idle.BudgetCommitmentID, Limits: idle.Limits},
		Birth:     &idle.Birth, Actual: idle.Actual}
	require.NoError(t, idle.matchHugeView(view))
	for name, change := range map[string]func(*View){
		"missing-birth":      func(v *View) { v.Birth = nil },
		"changed-floor":      func(v *View) { v.IssuerFloorEpoch++ },
		"changed-commitment": func(v *View) { v.Bootstrap.BudgetCommitmentID = "other" },
		"normal-source":      func(v *View) { v.Actual.HugeArrayPools = nil },
		"unconfirmed":        func(v *View) { v.BootstrapApplied = false },
	} {
		t.Run(name, func(t *testing.T) {
			other := view
			change(&other)
			require.Error(t, idle.matchHugeView(other))
		})
	}
}
