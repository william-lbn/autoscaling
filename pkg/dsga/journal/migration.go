package journal

import (
	"fmt"
	"strconv"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

// MigrationSource只保存原Owner在本次接受前完整重读的来源，不能由管理HTTP
// 传入。Model只检查身份和形状；原Owner适配器必须认证实际PG/Root idle、
// nonce、资格及QEMU ABI，不能把本结构可解码当成物理或迁移资格。
type MigrationSource struct {
	ProtocolVersion        uint32                   `json:"protocol_version"`
	VMGeneration           int64                    `json:"vm_generation"`
	RuntimeContractVersion uint32                   `json:"runtime_contract_version"`
	Birth                  vmv1.DSGAObjectReference `json:"birth"`
	RunnerPod              vmv1.DSGAObjectReference `json:"runner_pod"`
	Node                   vmv1.DSGAObjectReference `json:"node"`
	HostOrigin             string                   `json:"host_origin"`
	FrozenVMSpecSHA256     string                   `json:"frozen_vm_spec_sha256"`
	QualifiedProfileSHA256 string                   `json:"qualified_profile_sha256"`
	QEMUABISHA256          string                   `json:"qemu_abi_sha256"`
	RootSnapshotSHA256     string                   `json:"root_snapshot_sha256"`
	PGSnapshotSHA256       string                   `json:"pg_snapshot_sha256"`
	HostBackingSHA256      string                   `json:"host_backing_sha256,omitempty"`
	Guest                  resourceguard.Identity   `json:"guest"`
	PG                     control.Instance         `json:"pg"`
	CPU                    runnercpu.Observation    `json:"cpu"`
	OriginalRootIdle       bool                     `json:"original_root_idle"`
	OriginalPGIdle         bool                     `json:"original_pg_idle"`
}

func (s MigrationSource) Validate() error {
	if s.ProtocolVersion != 1 || s.VMGeneration <= 0 || !vmv1.RuntimeHasFixedCPU(s.RuntimeContractVersion) || s.Birth.Validate() != nil || s.RunnerPod.Validate() != nil || s.Node.Validate() != nil || control.ValidateIncarnation(s.HostOrigin) != nil || s.Guest.Validate() != nil || s.PG.Validate() != nil || s.CPU.Validate() != nil || s.CPU.Pending || s.CPU.Generation != s.VMGeneration || runnercpu.ValidateObservationNonce(s.CPU.ObservationNonce) != nil || !s.OriginalRootIdle || !s.OriginalPGIdle {
		return fmt.Errorf("complete original idle migration source is not confirmed")
	}
	for _, hash := range []string{s.FrozenVMSpecSHA256, s.QualifiedProfileSHA256, s.QEMUABISHA256, s.RootSnapshotSHA256, s.PGSnapshotSHA256} {
		if !lifecycleDigest(hash) {
			return fmt.Errorf("complete original migration source digest required")
		}
	}
	if s.RuntimeContractVersion == vmv1.RuntimeContractHostHuge {
		if !lifecycleDigest(s.HostBackingSHA256) {
			return fmt.Errorf("Runtime2 migration requires original actual Host backing source")
		}
	} else if s.HostBackingSHA256 != "" {
		return fmt.Errorf("historical CPU profile cannot acquire Host huge qualification")
	}
	if s.CPU.Identity.VMUID != s.PG.VMUID || s.CPU.Identity.ComputeInstanceID != s.PG.ComputeInstanceID || s.Guest.VMUID != s.PG.VMUID || s.Guest.ComputeInstanceID != s.PG.ComputeInstanceID || s.CPU.Identity.RunnerPodUID != s.RunnerPod.UID || s.CPU.Identity.NodeUID != s.Node.UID || s.CPU.NodeCommitment.LedgerOrigin != s.HostOrigin {
		return fmt.Errorf("migration source changed original VM/Compute/Runner/Node binding")
	}
	return nil
}

// TargetIntent必须在创建目标Pod、Node容量CAS或QMP前写入原WAL。目标创建
// 回复未知时按本名字/Node/原CRD恢复，不能重新选择Node或生成另一个目标。
type MigrationTargetIntent struct {
	ProtocolVersion        uint32                   `json:"protocol_version"`
	Node                   vmv1.DSGAObjectReference `json:"node"`
	PodName                string                   `json:"pod_name"`
	HostOrigin             string                   `json:"host_origin"`
	QualifiedProfileSHA256 string                   `json:"qualified_profile_sha256"`
	QEMUABISHA256          string                   `json:"qemu_abi_sha256"`
	FixedResourceSHA256    string                   `json:"fixed_resource_sha256"`
}

func (t MigrationTargetIntent) ValidateFor(s MigrationSource) error {
	if t.Node.Name == s.Node.Name || t.HostOrigin == s.HostOrigin {
		return fmt.Errorf("migration target must have a separate Node name and Host ledger origin")
	}
	if t.ProtocolVersion != 1 || t.Node.Validate() != nil || t.Node.UID == s.Node.UID || control.ValidateID(t.PodName, "migration target Pod") != nil || control.ValidateIncarnation(t.HostOrigin) != nil || t.QualifiedProfileSHA256 != s.QualifiedProfileSHA256 || t.QEMUABISHA256 != s.QEMUABISHA256 || !lifecycleDigest(t.FixedResourceSHA256) {
		return fmt.Errorf("target must retain same qualified profile/ABI and independent original Host")
	}
	return nil
}

// Target只在原Pod真实UID、原Node完整最大持有和实际paused QEMU/Birth均核实
// 后固定。这里只记录引用，不从paused、spec或数值相同自行认证目标已合格。

// TargetHold在目标唯一Pod实际UID和Node完整最大包真实固定后、Runner启动前
// 持久保存。它不是paused Birth，也不从Pod.spec自证已经取得物理额度。
type MigrationTargetHold struct {
	ProtocolVersion     uint32                   `json:"protocol_version"`
	Pod                 vmv1.DSGAObjectReference `json:"pod"`
	Node                vmv1.DSGAObjectReference `json:"node"`
	HostOrigin          string                   `json:"host_origin"`
	Claim               budget.ObjectRef         `json:"claim"`
	ClaimSHA256         string                   `json:"claim_sha256"`
	FixedResourceSHA256 string                   `json:"fixed_resource_sha256"`
}

func (h MigrationTargetHold) ValidateFor(intent MigrationTargetIntent, source MigrationSource) error {
	if h.ProtocolVersion != 1 || h.Pod.Validate() != nil || h.Pod.Name != intent.PodName || h.Pod.UID == source.RunnerPod.UID || h.Node != intent.Node || h.HostOrigin != intent.HostOrigin || h.Claim.Validate() != nil || !lifecycleDigest(h.ClaimSHA256) || h.FixedResourceSHA256 != intent.FixedResourceSHA256 {
		return fmt.Errorf("original target Pod UID and complete independent Node hold must be fixed before QEMU")
	}
	return nil
}

type MigrationTarget struct {
	ProtocolVersion  uint32                   `json:"protocol_version"`
	Pod              vmv1.DSGAObjectReference `json:"pod"`
	Birth            vmv1.DSGAObjectReference `json:"birth"`
	HostHold         budget.ObjectRef         `json:"host_hold"`
	HostHoldSHA256   string                   `json:"host_hold_sha256"`
	PausedQEMUSHA256 string                   `json:"paused_qemu_sha256"`
}

func (t MigrationTarget) ValidateFor(intent MigrationTargetIntent, s MigrationSource) error {
	if t.ProtocolVersion != 1 || t.Pod.Validate() != nil || t.Pod.Name != intent.PodName || t.Pod.UID == s.RunnerPod.UID || t.Birth.Validate() != nil || t.Birth == s.Birth || t.HostHold.Validate() != nil || !lifecycleDigest(t.HostHoldSHA256) || !lifecycleDigest(t.PausedQEMUSHA256) {
		return fmt.Errorf("original paused target Birth/Pod/maximum Host hold required")
	}
	return nil
}

type MigrationSourceExit struct {
	ProtocolVersion          uint32                   `json:"protocol_version"`
	Birth                    vmv1.DSGAObjectReference `json:"birth"`
	ExitClaim                budget.ObjectRef         `json:"exit_claim"`
	ExitSHA256               string                   `json:"exit_sha256"`
	QEMUPID                  uint32                   `json:"qemu_pid"`
	QEMUStartTicks           uint64                   `json:"qemu_start_ticks"`
	MigrationCompletedSHA256 string                   `json:"migration_completed_sha256"`
	SourcePostMigrateSHA256  string                   `json:"source_postmigrate_sha256"`
	OriginalWaitObserved     bool                     `json:"original_wait_observed"`
}

func (e MigrationSourceExit) ValidateFor(s MigrationSource) error {
	if e.ProtocolVersion != 1 || e.Birth != s.Birth || e.ExitClaim.Validate() != nil || e.QEMUPID != s.CPU.QEMUPID || e.QEMUStartTicks != s.CPU.QEMUStartTicks || !e.OriginalWaitObserved {
		return fmt.Errorf("source seal requires original unique QEMU Wait and Birth")
	}
	for _, hash := range []string{e.ExitSHA256, e.MigrationCompletedSHA256, e.SourcePostMigrateSHA256} {
		if !lifecycleDigest(hash) {
			return fmt.Errorf("actual migration completion/postmigrate/source exit evidence required")
		}
	}
	return nil
}

// RuntimeBinding保留不可变原Birth，另由原handoff选择当前target。它不改
// Guest cgroup身份/PG boot，不把旧Node资格重新贴到目标；原源仍永久禁止执行。
type RuntimeBinding struct {
	ProtocolVersion   uint32                   `json:"protocol_version"`
	OriginalBirth     vmv1.DSGAObjectReference `json:"original_birth"`
	CurrentBirth      vmv1.DSGAObjectReference `json:"current_birth"`
	CurrentRunnerPod  vmv1.DSGAObjectReference `json:"current_runner_pod"`
	CurrentNode       vmv1.DSGAObjectReference `json:"current_node"`
	CurrentHostOrigin string                   `json:"current_host_origin"`
	Migration         vmv1.DSGAObjectReference `json:"migration"`
	Handoff           budget.ObjectRef         `json:"handoff"`
	HandoffSHA256     string                   `json:"handoff_sha256"`
	Guest             resourceguard.Identity   `json:"guest"`
	PG                control.Instance         `json:"pg"`
}

func (b RuntimeBinding) Validate() error {
	if b.ProtocolVersion != 1 || b.OriginalBirth.Validate() != nil || b.CurrentBirth.Validate() != nil || b.CurrentBirth == b.OriginalBirth || b.CurrentRunnerPod.Validate() != nil || b.CurrentNode.Validate() != nil || control.ValidateIncarnation(b.CurrentHostOrigin) != nil || b.Migration.Validate() != nil || b.Handoff.Validate() != nil || !lifecycleDigest(b.HandoffSHA256) || b.Guest.Validate() != nil || b.PG.Validate() != nil || b.Guest.VMUID != b.PG.VMUID || b.Guest.ComputeInstanceID != b.PG.ComputeInstanceID {
		return fmt.Errorf("complete original handoff runtime binding required")
	}
	return nil
}

type MigrationOperation struct {
	ProtocolVersion              uint32                    `json:"protocol_version"`
	Request                      vmv1.DSGAMigrationRequest `json:"request"`
	Migration                    vmv1.DSGAObjectReference  `json:"migration"`
	Origin                       Owner                     `json:"origin"`
	AcceptedSequence             control.Uint64            `json:"accepted_sequence"`
	Source                       MigrationSource           `json:"source"`
	TargetIntent                 *MigrationTargetIntent    `json:"target_intent,omitempty"`
	TargetHold                   *MigrationTargetHold      `json:"target_hold,omitempty"`
	Target                       *MigrationTarget          `json:"target,omitempty"`
	SourceNoResumeIntentSequence control.Uint64            `json:"source_no_resume_intent_sequence,omitempty"`
	SourceRouteClosureSHA256     string                    `json:"source_route_closure_sha256,omitempty"`
	SourceExit                   *MigrationSourceExit      `json:"source_exit,omitempty"`
	TargetMayHaveRunSequence     control.Uint64            `json:"target_may_have_run_sequence,omitempty"`
	TargetRouteSHA256            string                    `json:"target_route_sha256,omitempty"`
	SourceRetirementSHA256       string                    `json:"source_retirement_sha256,omitempty"`
	CompletedSequence            control.Uint64            `json:"completed_sequence,omitempty"`
}

func (m Model) MigrationBlocksResources() bool {
	return m.Migration != nil && m.Migration.CompletedSequence == 0
}
func (m Model) SourceRunnerExecutionForbidden(podUID string) bool {
	if m.RuntimeBinding != nil && podUID != m.RuntimeBinding.CurrentRunnerPod.UID {
		return true
	}
	return m.Migration != nil && m.Migration.SourceNoResumeIntentSequence != 0 && podUID == m.Migration.Source.RunnerPod.UID
}
func (m Model) validateMigration() error {
	if b := m.RuntimeBinding; b != nil {
		if b.Validate() != nil || b.PG.VMUID != m.VMUID || m.PGInstance == nil || b.PG != *m.PGInstance || m.ResourceIdentity == nil || b.Guest != *m.ResourceIdentity {
			return fmt.Errorf("runtime handoff changed original Guest/PG identity")
		}
	}
	op := m.Migration
	if op == nil {
		if m.RuntimeBinding != nil {
			return fmt.Errorf("runtime handoff lost its original migration WAL")
		}
		return nil
	}
	name, err := op.Request.MigrationName()
	if op.ProtocolVersion != 1 || err != nil || op.Migration.Validate() != nil || op.Migration.Name != name || op.Origin.Validate() != nil || op.Origin.Epoch > m.Owner.Epoch || op.Origin.Epoch == m.Owner.Epoch && op.Origin != m.Owner || op.AcceptedSequence == 0 || op.AcceptedSequence > m.Sequence || op.Source.Validate() != nil || op.Request.VMUID != m.VMUID || op.Request.Incarnation != m.Incarnation || op.Source.CPU.Identity.Incarnation != m.Incarnation || op.Source.VMGeneration < op.Request.ObservedVMGeneration || op.Source.Birth != op.Request.SourceBirth || op.Source.HostOrigin != op.Request.SourceHostOrigin || m.PGInstance == nil || op.Source.PG != *m.PGInstance || m.ResourceIdentity == nil || op.Source.Guest != *m.ResourceIdentity || op.Request.ComputeInstanceID != op.Source.PG.ComputeInstanceID || op.Request.ExpectedPGBootID != strconv.FormatUint(uint64(op.Source.PG.PGBootID), 10) || op.Request.ExpectedGuestBootID != op.Source.Guest.GuestBootID {
		return fmt.Errorf("migration WAL changed original CRD/Owner/VM/Birth/PG/Guest source")
	}
	if m.Active != nil && m.MigrationBlocksResources() {
		return fmt.Errorf("migration and original memory/cache operation cannot execute concurrently")
	}
	if op.TargetIntent != nil && op.TargetIntent.ValidateFor(op.Source) != nil {
		return fmt.Errorf("migration changed frozen target intent")
	}
	if op.TargetHold != nil && (op.TargetIntent == nil || op.TargetHold.ValidateFor(*op.TargetIntent, op.Source) != nil) {
		return fmt.Errorf("migration lost original pre-QEMU target Host hold")
	}
	if op.Target != nil && (op.TargetIntent == nil || op.TargetHold == nil || op.Target.Pod != op.TargetHold.Pod || op.Target.HostHold != op.TargetHold.Claim || op.Target.HostHoldSHA256 != op.TargetHold.ClaimSHA256 || op.Target.ValidateFor(*op.TargetIntent, op.Source) != nil) {
		return fmt.Errorf("migration lost original paused target")
	}
	// 同一 VM 每次 CAS 只推进一条事实。允许中途接管等附加写入，但不能压掉
	// 计划、持有、暂停出生、禁回源这四步。先比较再相减，避免无符号回绕。
	if op.SourceNoResumeIntentSequence != 0 && (op.Target == nil || op.SourceNoResumeIntentSequence < op.AcceptedSequence ||
		op.SourceNoResumeIntentSequence-op.AcceptedSequence < 4 || op.SourceNoResumeIntentSequence > m.Sequence) {
		return fmt.Errorf("source no-resume intent requires persisted paused target")
	}
	if op.SourceRouteClosureSHA256 != "" && (op.SourceNoResumeIntentSequence == 0 || !lifecycleDigest(op.SourceRouteClosureSHA256)) {
		return fmt.Errorf("source routing closure has no original no-resume intent")
	}
	if op.SourceExit != nil && (op.SourceRouteClosureSHA256 == "" || op.SourceExit.ValidateFor(op.Source) != nil) {
		return fmt.Errorf("source exit seal lacks original route closure and actual completion/Wait")
	}
	// 禁回源之后依次写入旧路由关闭、源退出、目标授权。
	if op.TargetMayHaveRunSequence != 0 && (op.SourceExit == nil || op.TargetMayHaveRunSequence > m.Sequence ||
		op.TargetMayHaveRunSequence < op.SourceNoResumeIntentSequence || op.TargetMayHaveRunSequence-op.SourceNoResumeIntentSequence < 3) {
		return fmt.Errorf("target may run only after durable original source exit seal")
	}
	if m.RuntimeBinding != nil {
		b := m.RuntimeBinding
		if op.Target == nil || op.TargetMayHaveRunSequence == 0 || b.Migration != op.Migration || b.OriginalBirth != op.Source.Birth || b.CurrentBirth != op.Target.Birth || b.CurrentRunnerPod != op.Target.Pod || b.CurrentNode != op.TargetIntent.Node || b.CurrentHostOrigin != op.TargetIntent.HostOrigin {
			return fmt.Errorf("handoff changed original accepted target")
		}
	}
	// 两份终态凭证与完成序号由同一次 VM CAS 落盘。恢复时不拼接半份凭证，
	// 目标授权后还须依次持久化运行绑定和完成凭证才能解除互斥。
	if op.CompletedSequence == 0 {
		if op.TargetRouteSHA256 != "" || op.SourceRetirementSHA256 != "" {
			return fmt.Errorf("migration completion evidence without its atomic completion sequence")
		}
	} else if m.RuntimeBinding == nil || op.CompletedSequence < op.TargetMayHaveRunSequence ||
		op.CompletedSequence-op.TargetMayHaveRunSequence < 2 ||
		op.CompletedSequence > m.Sequence || !lifecycleDigest(op.TargetRouteSHA256) || !lifecycleDigest(op.SourceRetirementSHA256) {
		return fmt.Errorf("migration complete requires native handoff, target route and whole original source retirement after authorization")
	}
	return nil
}
func cloneMigration(op *MigrationOperation) *MigrationOperation {
	if op == nil {
		return nil
	}
	copy := *op
	if op.TargetHold != nil {
		v := *op.TargetHold
		copy.TargetHold = &v
	}
	if op.TargetIntent != nil {
		v := *op.TargetIntent
		copy.TargetIntent = &v
	}
	if op.Target != nil {
		v := *op.Target
		copy.Target = &v
	}
	if op.SourceExit != nil {
		v := *op.SourceExit
		copy.SourceExit = &v
	}
	return &copy
}
func (m Model) BeginMigration(actor Owner, request vmv1.DSGAMigrationRequest, crd vmv1.DSGAObjectReference, source MigrationSource) (Model, Disposition, error) {
	if err := m.Validate(); err != nil {
		return m, Stale, err
	}
	if actor != m.Owner {
		return m, Stale, fmt.Errorf("original migration Owner changed")
	}
	if request.Validate() != nil || crd.Validate() != nil {
		return m, Conflict, fmt.Errorf("complete original immutable migration request/actual CRD UID required")
	}
	if m.Migration != nil {
		if m.Migration.Request == request && m.Migration.Migration == crd {
			return m.Clone(), Replayed, nil
		}
		return m, Busy, nil
	}
	if m.Active != nil || m.ServiceClosure != nil || m.InitialHeld != nil && !m.InitialAdmissionReady() || source.CPU.Pending || !source.OriginalPGIdle || !source.OriginalRootIdle {
		return m, Busy, nil
	}
	next, err := m.next(actor)
	if err != nil {
		return m, Stale, err
	}
	next.Migration = &MigrationOperation{ProtocolVersion: 1, Request: request, Migration: crd, Origin: actor, AcceptedSequence: next.Sequence, Source: source}
	if err = next.Validate(); err != nil {
		return m, Conflict, err
	}
	return next, Accepted, nil
}
func (m Model) migrationNext(actor Owner, uid string) (Model, error) {
	if err := m.Validate(); err != nil {
		return m, err
	}
	if m.Migration == nil || m.Migration.Migration.UID != uid || m.Migration.CompletedSequence != 0 {
		return m, fmt.Errorf("original active migration UID required")
	}
	return m.next(actor)
}
func (m Model) PlanMigrationTarget(actor Owner, uid string, intent MigrationTargetIntent) (Model, error) {
	if m.Migration != nil && m.Migration.TargetIntent != nil {
		if actor != m.Owner || m.Migration.Migration.UID != uid || *m.Migration.TargetIntent != intent {
			return m, fmt.Errorf("original migration target intent cannot change")
		}
		return m.Clone(), nil
	}
	next, err := m.migrationNext(actor, uid)
	if err != nil {
		return m, err
	}
	if intent.ValidateFor(next.Migration.Source) != nil {
		return m, fmt.Errorf("independent qualified target intent required")
	}
	next.Migration.TargetIntent = &intent
	return next, next.Validate()
}
func (m Model) BindMigrationTarget(actor Owner, uid string, target MigrationTarget) (Model, error) {
	if m.Migration != nil && m.Migration.Target != nil {
		if actor != m.Owner || m.Migration.Migration.UID != uid || *m.Migration.Target != target {
			return m, fmt.Errorf("original paused target cannot change")
		}
		return m.Clone(), nil
	}
	next, err := m.migrationNext(actor, uid)
	if err != nil {
		return m, err
	}
	if next.Migration.TargetIntent == nil || next.Migration.TargetHold == nil || target.Pod != next.Migration.TargetHold.Pod || target.HostHold != next.Migration.TargetHold.Claim || target.HostHoldSHA256 != next.Migration.TargetHold.ClaimSHA256 || target.ValidateFor(*next.Migration.TargetIntent, next.Migration.Source) != nil {
		return m, fmt.Errorf("original target intent and actual paused Birth/hold required")
	}
	next.Migration.Target = &target
	return next, next.Validate()
}

// Intent先CAS成功才能关闭Ready/发送迁移。它永久禁止原源重启；即使后续
// HTTP/QMP未知也不撤销。这个方法不声称源已经停止或PG已经正常退出。
func (m Model) BeginMigrationNoResume(actor Owner, uid string) (Model, error) {
	if m.Migration != nil && m.Migration.SourceNoResumeIntentSequence != 0 {
		if actor != m.Owner || m.Migration.Migration.UID != uid {
			return m, fmt.Errorf("original no-resume intent changed")
		}
		return m.Clone(), nil
	}
	next, err := m.migrationNext(actor, uid)
	if err != nil {
		return m, err
	}
	if next.Migration.Target == nil {
		return m, fmt.Errorf("original paused fully held target required before source no-resume intent")
	}
	next.Migration.SourceNoResumeIntentSequence = next.Sequence
	return next, next.Validate()
}
func (m Model) RecordMigrationSourceRouteClosed(actor Owner, uid, hash string) (Model, error) {
	next, err := m.migrationNext(actor, uid)
	if err != nil {
		return m, err
	}
	op := next.Migration
	if op.SourceNoResumeIntentSequence == 0 || !lifecycleDigest(hash) || op.SourceRouteClosureSHA256 != "" && op.SourceRouteClosureSHA256 != hash {
		return m, fmt.Errorf("original source route closure must follow no-resume intent")
	}
	if op.SourceRouteClosureSHA256 == hash {
		return m.Clone(), nil
	}
	op.SourceRouteClosureSHA256 = hash
	return next, next.Validate()
}
func (m Model) SealMigrationSourceExit(actor Owner, uid string, exit MigrationSourceExit) (Model, error) {
	next, err := m.migrationNext(actor, uid)
	if err != nil {
		return m, err
	}
	op := next.Migration
	if op.SourceRouteClosureSHA256 == "" || exit.ValidateFor(op.Source) != nil || op.SourceExit != nil && *op.SourceExit != exit {
		return m, fmt.Errorf("original source completion/postmigrate/unique Wait required")
	}
	if op.SourceExit != nil {
		return m.Clone(), nil
	}
	op.SourceExit = &exit
	return next, next.Validate()
}

// TargetMayHaveRun在发送cont前同原VM CAS写入；回复未知不可回源，也不可
// 给另一target重新授权。源真实Wait封存之前，即使QMP stop也不能到达这里。
func (m Model) AuthorizeMigrationTarget(actor Owner, uid string) (Model, error) {
	next, err := m.migrationNext(actor, uid)
	if err != nil {
		return m, err
	}
	if next.Migration.SourceExit == nil {
		return m, fmt.Errorf("target cont forbidden before original source exit is sealed")
	}
	if next.Migration.TargetMayHaveRunSequence != 0 {
		return m.Clone(), nil
	}
	next.Migration.TargetMayHaveRunSequence = next.Sequence
	return next, next.Validate()
}
func (m Model) BindMigrationRuntime(actor Owner, uid string, binding RuntimeBinding) (Model, error) {
	next, err := m.migrationNext(actor, uid)
	if err != nil {
		return m, err
	}
	if binding.Validate() != nil || next.Migration.TargetMayHaveRunSequence == 0 {
		return m, fmt.Errorf("original target actual native handoff required")
	}
	if next.RuntimeBinding != nil {
		if *next.RuntimeBinding != binding {
			return m, fmt.Errorf("original runtime handoff cannot change")
		}
		return m.Clone(), nil
	}
	next.RuntimeBinding = &binding
	return next, next.Validate()
}
func (m Model) CompleteMigration(actor Owner, uid, targetRouteSHA, wholeSourceRetirementSHA string) (Model, error) {
	// 完成写入可能已成功而调用方失去回复。只允许现任 Owner 用原 UID 和
	// 两份完全相同的凭证读回终态。Store.apply 仍要重读并核对资源版本。
	if op := m.Migration; op != nil && op.CompletedSequence != 0 {
		if err := m.Validate(); err != nil {
			return m, err
		}
		if actor != m.Owner || uid != op.Migration.UID ||
			targetRouteSHA != op.TargetRouteSHA256 || wholeSourceRetirementSHA != op.SourceRetirementSHA256 {
			return m, fmt.Errorf("completed migration owner, UID or evidence changed")
		}
		return m.Clone(), nil
	}
	next, err := m.migrationNext(actor, uid)
	if err != nil {
		return m, err
	}
	if !lifecycleDigest(targetRouteSHA) || !lifecycleDigest(wholeSourceRetirementSHA) || next.RuntimeBinding == nil {
		return m, fmt.Errorf("migration completion requires native handoff, single target route and whole original source retirement")
	}
	next.Migration.TargetRouteSHA256 = targetRouteSHA
	next.Migration.SourceRetirementSHA256 = wholeSourceRetirementSHA
	next.Migration.CompletedSequence = next.Sequence
	return next, next.Validate()
}

func (s *MigrationSource) UnmarshalJSON(raw []byte) error {
	type plain MigrationSource
	var v plain
	if err := control.UnmarshalObject(raw, &v); err != nil {
		return err
	}
	*s = MigrationSource(v)
	return s.Validate()
}
func (op *MigrationOperation) UnmarshalJSON(raw []byte) error {
	type plain MigrationOperation
	var v plain
	if err := control.UnmarshalObject(raw, &v); err != nil {
		return err
	}
	*op = MigrationOperation(v)
	return nil
}
func (b *RuntimeBinding) UnmarshalJSON(raw []byte) error {
	type plain RuntimeBinding
	var v plain
	if err := control.UnmarshalObject(raw, &v); err != nil {
		return err
	}
	*b = RuntimeBinding(v)
	return b.Validate()
}

func (m Model) BindMigrationTargetHold(actor Owner, uid string, hold MigrationTargetHold) (Model, error) {
	next, err := m.migrationNext(actor, uid)
	if err != nil {
		return m, err
	}
	op := next.Migration
	if op.TargetIntent == nil || hold.ValidateFor(*op.TargetIntent, op.Source) != nil {
		return m, fmt.Errorf("original target intent and independently retained full Host hold required")
	}
	if op.TargetHold != nil {
		if *op.TargetHold != hold {
			return m, fmt.Errorf("original target Pod/Host claim UID cannot change")
		}
		return m.Clone(), nil
	}
	op.TargetHold = &hold
	return next, next.Validate()
}
