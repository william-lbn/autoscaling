package journal

import (
	"encoding/json"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/stretchr/testify/require"
	"strconv"
	"strings"
	"testing"
)

// 这些原生来源均为明确领域fixture，只验证WAL/互斥/恢复顺序，不是物理资格。
func migrationFixture(t *testing.T) (Model, vmv1.DSGAMigrationRequest, vmv1.DSGAObjectReference, MigrationSource) {
	m := initialBoundModel(t)
	_, command, receipt := initialDomain(t)
	var err error
	m, err = m.StartInitialAdmission(m.Owner, command)
	require.NoError(t, err)
	m, err = m.RecordInitialAdmission(m.Owner, receipt)
	require.NoError(t, err)
	source := MigrationSource{ProtocolVersion: 1, VMGeneration: 17, RuntimeContractVersion: 1, Birth: vmv1.DSGAObjectReference{Name: "source-birth", UID: "source-birth-uid"}, RunnerPod: vmv1.DSGAObjectReference{Name: "source", UID: "source-pod-uid"}, Node: vmv1.DSGAObjectReference{Name: "source-node", UID: "source-node-uid"}, HostOrigin: strings.Repeat("b", 32), FrozenVMSpecSHA256: strings.Repeat("c", 64), QualifiedProfileSHA256: strings.Repeat("d", 64), QEMUABISHA256: strings.Repeat("e", 64), RootSnapshotSHA256: strings.Repeat("f", 64), PGSnapshotSHA256: strings.Repeat("a", 64), Guest: *m.ResourceIdentity, PG: *m.PGInstance, OriginalRootIdle: true, OriginalPGIdle: true}
	source.CPU = runnercpu.Observation{ProtocolVersion: 1, Scope: runnercpu.Scope, ObservationNonce: strings.Repeat("1", 32), ObservedBootTimeNS: 1, Identity: runnercpu.Identity{VMUID: m.VMUID, ComputeInstanceID: m.PGInstance.ComputeInstanceID, Incarnation: m.Incarnation, RunnerPodUID: source.RunnerPod.UID, RunnerBootID: strings.Repeat("2", 32), NodeUID: source.Node.UID}, Generation: 17, CgroupDevice: 11, CgroupInode: 13, QEMUPID: 19, QEMUStartTicks: 23, QuotaUS: 50000, PeriodUS: 100000, Weight: 100, OnlineVCPUs: 1, MaximumVCPUs: 2, TargetMillicores: 500, MaximumMillicores: 2000, CommittedMillicores: 2000, NodeCommitment: runnercpu.NodeCommitment{ProtocolVersion: 1, Scope: runnercpu.NodeCommitmentScope, LedgerOrigin: source.HostOrigin, LedgerSequence: 1, NodeResourceVersion: "node-rv", CommittedMillicores: 2000}}
	request := vmv1.DSGAMigrationRequest{ProtocolVersion: 1, OperationUUID: "19e78471-92a7-403e-a9da-c8b877ef02f1", RequestID: "product-migration", VMUID: m.VMUID, Incarnation: m.Incarnation, ComputeInstanceID: m.PGInstance.ComputeInstanceID, ObservedVMGeneration: 15, ExpectedPGBootID: strconv.FormatUint(uint64(m.PGInstance.PGBootID), 10), ExpectedGuestBootID: m.ResourceIdentity.GuestBootID, SourceBirth: source.Birth, SourceHostOrigin: source.HostOrigin}
	name, err := request.MigrationName()
	require.NoError(t, err)
	crd := vmv1.DSGAObjectReference{Name: name, UID: "actual-migration-crd-uid"}
	require.NoError(t, source.Validate())
	return m, request, crd, source
}
func acceptedMigration(t *testing.T) Model {
	m, r, id, s := migrationFixture(t)
	next, disposition, err := m.BeginMigration(m.Owner, r, id, s)
	require.NoError(t, err)
	require.Equal(t, Accepted, disposition)
	return next
}
func pausedMigration(t *testing.T) Model {
	m := acceptedMigration(t)
	uid := m.Migration.Migration.UID
	intent := MigrationTargetIntent{ProtocolVersion: 1, Node: vmv1.DSGAObjectReference{Name: "target-node", UID: "target-node-uid"}, PodName: "target", HostOrigin: strings.Repeat("3", 32), QualifiedProfileSHA256: m.Migration.Source.QualifiedProfileSHA256, QEMUABISHA256: m.Migration.Source.QEMUABISHA256, FixedResourceSHA256: strings.Repeat("4", 64)}
	var err error
	m, err = m.PlanMigrationTarget(m.Owner, uid, intent)
	require.NoError(t, err)
	target := MigrationTarget{ProtocolVersion: 1, Pod: vmv1.DSGAObjectReference{Name: "target", UID: "target-pod-uid"}, Birth: vmv1.DSGAObjectReference{Name: "target-birth", UID: "target-birth-uid"}, HostHold: budget.ObjectRef{Name: "target-max-hold", UID: "target-max-hold-uid"}, HostHoldSHA256: strings.Repeat("5", 64), PausedQEMUSHA256: strings.Repeat("6", 64)}
	// 真正启动前先固定同原Pod UID/原Node最大包，再记录实际paused Birth。
	hold := MigrationTargetHold{ProtocolVersion: 1, Pod: target.Pod, Node: intent.Node, HostOrigin: intent.HostOrigin, Claim: target.HostHold, ClaimSHA256: target.HostHoldSHA256, FixedResourceSHA256: intent.FixedResourceSHA256}
	m, err = m.BindMigrationTargetHold(m.Owner, uid, hold)
	require.NoError(t, err)
	m, err = m.BindMigrationTarget(m.Owner, uid, target)
	require.NoError(t, err)
	return m
}
func TestMigrationOriginalWALMutualExclusionPreservesLookup(t *testing.T) {
	m, request, crd, source := migrationFixture(t)
	var err error
	var disposition Disposition
	m, disposition, err = m.BeginMigration(m.Owner, request, crd, source)
	require.NoError(t, err)
	require.Equal(t, Accepted, disposition)
	require.EqualValues(t, 17, m.Migration.Source.VMGeneration, "Observed anchor15不能自授权floor，原Owner接受实际17")
	_, disposition, err = m.Begin(m.Owner, testRequest(m, 1, control.Grow), 0)
	require.NoError(t, err)
	require.Equal(t, Busy, disposition)
	replay, disposition, err := m.BeginMigration(m.Owner, request, crd, source)
	require.NoError(t, err)
	require.Equal(t, Replayed, disposition)
	require.Equal(t, m, replay)
	clone := m.Clone()
	clone.Migration.Request.RequestID = "changed"
	require.NotEqual(t, m, clone)
	_, encoded, err := encode(m, MaxEncodedBytes)
	require.NoError(t, err)
	restored, err := decode(encoded, m.VMUID, m.Incarnation)
	require.NoError(t, err)
	require.Equal(t, m, restored)
	raw, err := json.Marshal(m)
	require.NoError(t, err)
	require.Contains(t, string(raw), `"migration"`)
	require.EqualValues(t, 9, m.ProtocolVersion, "迁移协议正交，不改旧生命周期主版本")
}
func TestMigrationPendingCannotBeOverwrittenAndTargetIdentityFreezes(t *testing.T) {
	for _, mode := range []string{"cpu-pending", "root-pending", "pg-pending", "wrong-boot", "wrong-source-birth", "future-profile", "changed-incarnation"} {
		t.Run(mode, func(t *testing.T) {
			m, r, id, s := migrationFixture(t)
			switch mode {
			case "cpu-pending":
				s.CPU.Pending = true
			case "root-pending":
				s.OriginalRootIdle = false
			case "pg-pending":
				s.OriginalPGIdle = false
			case "wrong-boot":
				r.ExpectedPGBootID = "1"
			case "wrong-source-birth":
				r.SourceBirth.UID = "different"
			case "future-profile":
				s.RuntimeContractVersion = 3
			case "changed-incarnation":
				s.CPU.Identity.Incarnation = strings.Repeat("7", 32)
			}
			next, d, err := m.BeginMigration(m.Owner, r, id, s)
			require.True(t, err != nil || d != Accepted)
			require.Equal(t, m, next)
		})
	}
	m := pausedMigration(t)
	intent := *m.Migration.TargetIntent
	intent.Node.UID = "another"
	_, err := m.PlanMigrationTarget(m.Owner, m.Migration.Migration.UID, intent)
	require.Error(t, err)
}
func migrationReadyToComplete(t *testing.T) Model {
	t.Helper()
	m := pausedMigration(t)
	uid := m.Migration.Migration.UID
	_, err := m.AuthorizeMigrationTarget(m.Owner, uid)
	require.Error(t, err)
	m, err = m.BeginMigrationNoResume(m.Owner, uid)
	require.NoError(t, err)
	require.True(t, m.SourceRunnerExecutionForbidden(m.Migration.Source.RunnerPod.UID))
	_, err = m.AuthorizeMigrationTarget(m.Owner, uid)
	require.Error(t, err, "QMP stop/no-resume intent不等于唯一Wait")
	m, err = m.RecordMigrationSourceRouteClosed(m.Owner, uid, strings.Repeat("8", 64))
	require.NoError(t, err)
	exit := MigrationSourceExit{ProtocolVersion: 1, Birth: m.Migration.Source.Birth, ExitClaim: budget.ObjectRef{Name: "source-exit", UID: "source-exit-uid"}, ExitSHA256: strings.Repeat("9", 64), QEMUPID: m.Migration.Source.CPU.QEMUPID, QEMUStartTicks: m.Migration.Source.CPU.QEMUStartTicks, MigrationCompletedSHA256: strings.Repeat("a", 64), SourcePostMigrateSHA256: strings.Repeat("b", 64), OriginalWaitObserved: true}
	wrong := exit
	wrong.OriginalWaitObserved = false
	_, err = m.SealMigrationSourceExit(m.Owner, uid, wrong)
	require.Error(t, err)
	m, err = m.SealMigrationSourceExit(m.Owner, uid, exit)
	require.NoError(t, err)
	require.Zero(t, m.Migration.TargetMayHaveRunSequence)
	m, err = m.AuthorizeMigrationTarget(m.Owner, uid)
	require.NoError(t, err)
	require.NotZero(t, m.Migration.TargetMayHaveRunSequence)
	_, encoded, err := encode(m, MaxEncodedBytes)
	require.NoError(t, err)
	m, err = decode(encoded, m.VMUID, m.Incarnation)
	require.NoError(t, err)
	old := m.Owner
	m, err = m.Takeover(old, "successor-owner")
	require.NoError(t, err)
	require.True(t, m.SourceRunnerExecutionForbidden(m.Migration.Source.RunnerPod.UID))
	require.NotZero(t, m.Migration.TargetMayHaveRunSequence)
	_, err = m.AuthorizeMigrationTarget(old, uid)
	require.Error(t, err, "旧Owner不能因源退出再授权")
	binding := RuntimeBinding{ProtocolVersion: 1, OriginalBirth: m.Migration.Source.Birth, CurrentBirth: m.Migration.Target.Birth, CurrentRunnerPod: m.Migration.Target.Pod, CurrentNode: m.Migration.TargetIntent.Node, CurrentHostOrigin: m.Migration.TargetIntent.HostOrigin, Migration: m.Migration.Migration, Handoff: budget.ObjectRef{Name: "handoff", UID: "handoff-uid"}, HandoffSHA256: strings.Repeat("c", 64), Guest: *m.ResourceIdentity, PG: *m.PGInstance}
	m, err = m.BindMigrationRuntime(m.Owner, uid, binding)
	require.NoError(t, err)
	return m
}

func TestMigrationSourceActualExitMustPrecedeTargetAuthorizationAndNeverResumes(t *testing.T) {
	m := migrationReadyToComplete(t)
	uid := m.Migration.Migration.UID
	_, err := m.CompleteMigration(m.Owner, uid, strings.Repeat("d", 64), "")
	require.Error(t, err, "QEMU Wait不释放wholePod/native持有")
	m, err = m.CompleteMigration(m.Owner, uid, strings.Repeat("d", 64), strings.Repeat("e", 64))
	require.NoError(t, err)
	require.True(t, m.SourceRunnerExecutionForbidden(m.Migration.Source.RunnerPod.UID))
	require.False(t, m.SourceRunnerExecutionForbidden(m.RuntimeBinding.CurrentRunnerPod.UID))
	require.False(t, m.MigrationBlocksResources())
}

func TestMigrationTargetHoldPrecedesPausedBirthAndCannotBeReplaced(t *testing.T) {
	complete := pausedMigration(t)
	uid := complete.Migration.Migration.UID
	early := complete.Clone()
	early.Migration.Target = nil
	early.Migration.TargetHold = nil
	require.NoError(t, early.Validate())
	_, err := early.BindMigrationTarget(early.Owner, uid, *complete.Migration.Target)
	require.Error(t, err, "没有原Host hold不得以paused Birth反向授权启动")
	held, err := early.BindMigrationTargetHold(early.Owner, uid, *complete.Migration.TargetHold)
	require.NoError(t, err)
	wrong := *complete.Migration.TargetHold
	wrong.Pod.UID = "another-target"
	_, err = held.BindMigrationTargetHold(held.Owner, uid, wrong)
	require.Error(t, err)
	copy := held.Clone()
	copy.Migration.TargetHold.Claim.UID = "changed"
	require.NotEqual(t, held.Migration.TargetHold.Claim, copy.Migration.TargetHold.Claim)
	actual, err := held.BindMigrationTarget(held.Owner, uid, *complete.Migration.Target)
	require.NoError(t, err)
	require.Equal(t, complete.Migration.Target, actual.Migration.Target)
}

func TestMigrationTargetRequiresIndependentNodeAndLedger(t *testing.T) {
	accepted := acceptedMigration(t)
	op := accepted.Migration
	valid := *pausedMigration(t).Migration.TargetIntent
	for _, tc := range []struct {
		name   string
		change func(*MigrationTargetIntent)
	}{
		{"reregistered source node", func(v *MigrationTargetIntent) { v.Node.Name = op.Source.Node.Name }},
		{"aliased source node UID", func(v *MigrationTargetIntent) { v.Node.UID = op.Source.Node.UID }},
		{"reused source ledger", func(v *MigrationTargetIntent) { v.HostOrigin = op.Source.HostOrigin }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			intent := valid
			tc.change(&intent)
			after, err := accepted.PlanMigrationTarget(accepted.Owner, op.Migration.UID, intent)
			require.Error(t, err)
			require.Equal(t, accepted, after)

			restored := accepted.Clone()
			restored.Migration.TargetIntent = &intent
			require.Error(t, restored.Validate())
		})
	}
}

func TestMigrationCompletionRejectsPartialOrReorderedJournal(t *testing.T) {
	ready := migrationReadyToComplete(t)
	done, err := ready.CompleteMigration(ready.Owner, ready.Migration.Migration.UID, strings.Repeat("d", 64), strings.Repeat("e", 64))
	require.NoError(t, err)
	for _, tc := range []struct {
		name        string
		breakRecord func(*MigrationOperation)
	}{
		{"missing sequence", func(op *MigrationOperation) { op.CompletedSequence = 0 }},
		{"route only", func(op *MigrationOperation) { op.CompletedSequence = 0; op.SourceRetirementSHA256 = "" }},
		{"retirement only", func(op *MigrationOperation) { op.CompletedSequence = 0; op.TargetRouteSHA256 = "" }},
		{"no resume at acceptance", func(op *MigrationOperation) { op.SourceNoResumeIntentSequence = op.AcceptedSequence }},
		{"missing paused birth step", func(op *MigrationOperation) { op.SourceNoResumeIntentSequence = op.AcceptedSequence + 3 }},
		{"missing exit step", func(op *MigrationOperation) { op.TargetMayHaveRunSequence = op.SourceNoResumeIntentSequence + 2 }},
		{"missing handoff step", func(op *MigrationOperation) { op.CompletedSequence = op.TargetMayHaveRunSequence + 1 }},
		{"completion at authorization", func(op *MigrationOperation) { op.CompletedSequence = op.TargetMayHaveRunSequence }},
		{"completion before authorization", func(op *MigrationOperation) { op.CompletedSequence = op.SourceNoResumeIntentSequence }},
		{"invalid route", func(op *MigrationOperation) { op.TargetRouteSHA256 = "invalid" }},
		{"missing retirement", func(op *MigrationOperation) { op.SourceRetirementSHA256 = "" }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			broken := done.Clone()
			tc.breakRecord(broken.Migration)
			require.Error(t, broken.Validate())
			op := broken.Migration
			_, err := broken.CompleteMigration(broken.Owner, op.Migration.UID, op.TargetRouteSHA256, op.SourceRetirementSHA256)
			require.Error(t, err)
		})
	}
	require.NoError(t, done.Validate())

	// 接管后可核实原有完成回执，但旧任失去读回权限，现任也不能重新授权目标。
	owner := done.Owner
	taken, err := done.Takeover(owner, "post-completion-owner")
	require.NoError(t, err)
	op := taken.Migration
	_, err = taken.CompleteMigration(owner, op.Migration.UID, op.TargetRouteSHA256, op.SourceRetirementSHA256)
	require.Error(t, err)
	replayed, err := taken.CompleteMigration(taken.Owner, op.Migration.UID, op.TargetRouteSHA256, op.SourceRetirementSHA256)
	require.NoError(t, err)
	require.Equal(t, taken, replayed)
	_, err = taken.AuthorizeMigrationTarget(taken.Owner, op.Migration.UID)
	require.Error(t, err)
}
