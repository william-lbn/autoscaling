package owner

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"
	"strconv"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	vmtyped "github.com/neondatabase/autoscaling/neonvm/client/clientset/versioned/typed/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

var ErrMigrationQualification = errors.New("original migration platform and portable execution profile are not qualified")

type migrationSources struct {
	vms    vmtyped.NeonvmV1Interface
	runner *cpureader.Reader
}

// 只读来源由原Agent的固定Kube客户端构造，不接受管理调用方的URL或回执。
// 没有新资格配置也可观察实际缺项，不能让新镜像自动升级旧VM迁移能力。
func (w *PGWorker) ConfigureMigrationReaders(vms vmtyped.NeonvmV1Interface) error {
	if w == nil || w.running.Load() || w.migrationSources != nil || w.productionCore == nil || w.resourceOwner == nil || w.safety == nil || vms == nil {
		return fmt.Errorf("unstarted original production migration readers required")
	}
	runner, err := cpureader.New(w.productionCore, vms)
	if err != nil {
		return err
	}
	w.migrationSources = &migrationSources{vms: vms, runner: runner}
	return nil
}

// Preflight只保留一次原来源观察。Qualified永远不能由这些事实自授；独立profile、
// 两Node原资格和后续双端持有仍是新接受/执行的前置，不是另一份预算账本。
type MigrationSourcePreflight struct {
	ProtocolVersion    uint32                               `json:"protocol_version"`
	Migration          vmv1.DSGAObjectReference             `json:"migration"`
	VMGeneration       int64                                `json:"vm_generation"`
	FrozenVMSpecSHA256 string                               `json:"frozen_vm_spec_sha256"`
	RootStableSHA256   string                               `json:"root_stable_sha256"`
	Root               resourceguard.MigrationIdleReadback  `json:"root"`
	PG                 control.MemoryResponse               `json:"pg"`
	LFC                control.LFCAllocationResponse        `json:"lfc"`
	Runner             cpureader.MigrationSourceObservation `json:"runner"`
	Qualified          bool                                 `json:"qualified"`
	Missing            []string                             `json:"missing"`
}

func migrationReplaySnapshot(ctx context.Context, store *journal.Store, s *journal.Snapshot, actor journal.Owner, selector control.MigrationSelector) (*journal.Snapshot, journal.Disposition, bool, error) {
	if selector.Validate() != nil || store == nil || s == nil {
		return nil, journal.Stale, false, fmt.Errorf("original migration replay identity required")
	}
	m := s.State()
	if m.Migration == nil {
		return s, journal.Stale, false, nil
	}
	op := m.Migration
	if op.Migration.Name != selector.Name || op.Migration.UID != selector.UID {
		return s, journal.Conflict, true, nil
	}
	// Store的原重放先于fresh source检查；不因源已退出、CRD GET未知或pending
	// 尚未结清而生成新迁移，也不把这一读回当成后续native动作许可。
	next, d, err := store.BeginMigration(ctx, s, actor, op.Request, op.Migration, journal.MigrationSource{})
	return next, d, true, err
}
func (w *PGWorker) controlMigration(ctx context.Context, s *journal.Snapshot, selector control.MigrationSelector, begin bool) (*journal.Snapshot, journal.Disposition, *MigrationSourcePreflight, error) {
	if begin {
		if replay, d, handled, err := migrationReplaySnapshot(ctx, w.session.store, s, w.session.Actor(), selector); handled || err != nil {
			return replay, d, nil, err
		}
	}
	preflight, err := w.observeMigrationSource(ctx, s, selector)
	if err != nil {
		return s, journal.Stale, nil, err
	}
	if begin {
		// 真实缺口保持明确：现有 -cpu max 与单Node资格不能自动变成跨Host
		// 可移植profile。待原不可变definition/两端资格接线后才调用Store.Begin。
		return s, journal.Stale, preflight, ErrMigrationQualification
	}
	return s, journal.Disposition(""), preflight, nil
}
func migrationCRDRequest(migration *vmv1.VirtualMachineMigration, vm *vmv1.VirtualMachine, selector control.MigrationSelector) (vmv1.DSGAMigrationRequest, error) {
	var zero vmv1.DSGAMigrationRequest
	if vm == nil || migration == nil || selector.Validate() != nil || migration.Name != selector.Name || string(migration.UID) != selector.UID || migration.Namespace != vm.Namespace || migration.ResourceVersion == "" || migration.DeletionTimestamp != nil || migration.Spec.VmName != vm.Name || migration.Spec.AllowPostCopy || migration.Spec.DSGA == nil {
		return zero, fmt.Errorf("actual original precopy migration CRD required")
	}
	request := *migration.Spec.DSGA
	name, err := request.MigrationName()
	owner := metav1.GetControllerOf(migration)
	if err != nil || name != migration.Name || request.Validate() != nil || vm.Spec.DSGABootstrap == nil || request.VMUID != string(vm.UID) || request.Incarnation != vm.Spec.DSGABootstrap.Incarnation || request.ComputeInstanceID != vm.Spec.DSGABootstrap.ComputeInstanceID || len(migration.OwnerReferences) != 1 || owner == nil || owner.UID != vm.UID || owner.Name != vm.Name || owner.Kind != "VirtualMachine" || owner.APIVersion != vmv1.SchemeGroupVersion.String() {
		return zero, fmt.Errorf("actual migration changed original VM/Compute/request/controller identity")
	}
	return request, nil
}

// 只比较原持久布局/身份与硬限；SQL正常流量可改变current等瞬时事实，不能
// 以观察值不变代替耐久idle，也不能要求业务完全静止才开始precopy。
func migrationRootStableSHA(v resourceguard.MigrationIdleReadback) (string, error) {
	if err := v.Validate(); err != nil {
		return "", err
	}
	var stage any
	if p := v.GuestPagePoolStage; p != nil {
		stage = []any{p.ProtocolVersion, p.Scope, p.Identity, p.IssuerFloor, p.RuntimeDocumentSHA256, p.PolicySHA256, p.ResourceSourceSHA256, p.OriginalBootstrapSHA256, p.EarlyZeroSHA256, p.NormalObservedSHA256, p.FinalObservedSHA256}
	}
	raw, err := json.Marshal([]any{v.ProtocolVersion, v.Identity, v.IssuerFloorEpoch, v.BudgetCommitmentID, v.ResourceRevision, v.Birth, v.NormalQuotaProtocolVersion, v.RootRecordSHA256, v.QuotaJournalSHA256, v.ArrayRegistrySHA256, v.NativePolicySHA256, v.ResourceSourceSHA256, v.PGBootID, v.ArrayMappingGeneration, v.HugeCgroupJournalSHA256, stage, v.Limits})
	if err != nil {
		return "", err
	}
	return vmguard.SourceDigest(raw), nil
}
func migrationPGStable(a, b control.MemoryResponse) bool {
	x, y := a.Observed, b.Observed
	return x.Instance == y.Instance && x.IssuerFloorEpoch == y.IssuerFloorEpoch && x.CapacityGeneration == y.CapacityGeneration && x.LowBuffers == y.LowBuffers && x.HighBuffers == y.HighBuffers && x.MaximumBuffers == y.MaximumBuffers && x.AdmissionOpen == y.AdmissionOpen && x.AdmissionRevision == y.AdmissionRevision && reflect.DeepEqual(x.Operation, y.Operation)
}
func migrationLFCStable(a, b control.LFCAllocationResponse) bool {
	x, y := a.Observed, b.Observed
	return a.Phase == b.Phase && reflect.DeepEqual(a.Original, b.Original) && x.PGBootID == y.PGBootID && x.CapacityGeneration == y.CapacityGeneration && x.IssuerFloorEpoch == y.IssuerFloorEpoch && x.LFCGeneration == y.LFCGeneration && x.LFCSequence == y.LFCSequence && x.SharedLimitBytes == y.SharedLimitBytes && x.MaxBytes == y.MaxBytes && x.ChunkBytes == y.ChunkBytes && x.Controlled == y.Controlled && x.PrewarmActive == y.PrewarmActive && x.OriginalCurrent == y.OriginalCurrent
}
func (w *PGWorker) observeMigrationSource(ctx context.Context, s *journal.Snapshot, selector control.MigrationSelector) (*MigrationSourcePreflight, error) {
	if w == nil || w.migrationSources == nil || w.client == nil || w.resourceOwner == nil || w.safety == nil || w.safety.claims == nil || w.qualification == nil || s == nil || selector.Validate() != nil {
		return nil, fmt.Errorf("complete original production migration sources unavailable")
	}
	ctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	m := s.State()
	vm := s.VirtualMachine()
	admission, closeIntent := w.client.PendingAdmission()
	if !s.Dispatchable() || m.Owner != w.session.Actor() || m.Active != nil || m.Migration != nil || m.ServiceClosure != nil || m.ResourceIdentity == nil || m.PGInstance == nil || !m.InitialAdmissionReady() || w.suspensionOperation != "" || vm.Status.Phase != vmv1.VmRunning ||
		w.client.Pending() != nil || w.client.PendingLFCAllocation() != nil || admission != nil || closeIntent != nil || w.client.PendingAdmissionContinuation() != nil {
		return nil, resourceguard.ErrUnknown
	}
	crd, err := w.migrationSources.vms.VirtualMachineMigrations(vm.Namespace).Get(ctx, selector.Name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	request, err := migrationCRDRequest(crd, vm, selector)
	if err != nil {
		return nil, err
	}
	if request.ExpectedGuestBootID != m.ResourceIdentity.GuestBootID || request.ExpectedPGBootID != strconv.FormatUint(uint64(m.PGInstance.PGBootID), 10) {
		return nil, fmt.Errorf("migration source changed original Guest or PG boot")
	}
	// 所有持有沿原Reader认证，不建立平行预算，也不调用带自动续租副作用的
	// inspectIdleService。此处不派PG Fence、Root repair或新Host承诺。
	if m.InitialHeld != nil {
		initial, e := m.InitialBudgetFor()
		if e != nil {
			return nil, e
		}
		if _, e = w.safety.claims.ReadInitialBudget(ctx, s, initial); e != nil {
			return nil, e
		}
	} else {
		if _, e := w.safety.claims.ReadCurrent(ctx, s); e != nil {
			return nil, e
		}
	}
	if _, err = w.safety.claims.Qualification(ctx, *w.qualification); err != nil {
		return nil, err
	}
	root, err := w.resourceOwner.client.ObserveMigrationIdle(ctx)
	if err != nil {
		return nil, err
	}
	rootSHA, err := migrationRootStableSHA(root)
	if err != nil {
		return nil, err
	}
	pg, err := w.client.Memory(ctx)
	if err != nil {
		return nil, err
	}
	lfc, err := w.client.LFCAllocationState(ctx)
	if err != nil {
		return nil, err
	}
	if root.Identity != *m.ResourceIdentity || root.IssuerFloorEpoch != m.Owner.Epoch || root.PGBootID != m.PGInstance.PGBootID || pg.Observed.Instance != *m.PGInstance || pg.Observed.IssuerFloorEpoch != m.Owner.Epoch || pg.Observed.LowBuffers != pg.Observed.HighBuffers || pg.Observed.Operation != nil && pg.Observed.Operation.Phase == control.Preparing ||
		lfc.Phase == "unconfirmed" || lfc.Observed.PGBootID != m.PGInstance.PGBootID || lfc.Observed.IssuerFloorEpoch != m.Owner.Epoch || lfc.Observed.CapacityGeneration != pg.Observed.CapacityGeneration || !lfc.Observed.Controlled || !lfc.Observed.OriginalCurrent || lfc.Observed.PrewarmActive {
		return nil, resourceguard.ErrUnknown
	}
	runner, err := w.migrationSources.runner.ObserveMigrationExecution(ctx, w.session.binding, m.PGInstance.ComputeInstanceID)
	if err != nil {
		return nil, err
	}
	if runner.Execution.Owner != m.Owner || runner.Execution.Status != "running" || !runner.Execution.Running || runner.Execution.Memory.ActualBytes != runner.Execution.Memory.RequestedBytes || runner.Execution.BirthClaim.Name != request.SourceBirth.Name || runner.Execution.BirthClaim.UID != request.SourceBirth.UID || runner.CPU.NodeCommitment.LedgerOrigin != request.SourceHostOrigin {
		return nil, fmt.Errorf("original migration Runner, birth or Host origin changed")
	}
	rootAfter, err := w.resourceOwner.client.ObserveMigrationIdle(ctx)
	if err != nil {
		return nil, err
	}
	afterSHA, err := migrationRootStableSHA(rootAfter)
	if err != nil || afterSHA != rootSHA {
		return nil, resourceguard.ErrUnknown
	}
	pgAfter, err := w.client.Memory(ctx)
	if err != nil {
		return nil, err
	}
	lfcAfter, err := w.client.LFCAllocationState(ctx)
	if err != nil {
		return nil, err
	}
	if !migrationPGStable(pg, pgAfter) || !migrationLFCStable(lfc, lfcAfter) {
		return nil, resourceguard.ErrUnknown
	}
	latest, err := w.session.checkSnapshot(ctx)
	if err != nil {
		return nil, err
	}
	current := latest.VirtualMachine()
	lastCRD, err := w.migrationSources.vms.VirtualMachineMigrations(vm.Namespace).Get(ctx, selector.Name, metav1.GetOptions{})
	if err != nil {
		return nil, err
	}
	if _, err = migrationCRDRequest(lastCRD, current, selector); err != nil {
		return nil, err
	}
	if latest.ResourceVersion() != s.ResourceVersion() || !reflect.DeepEqual(vm.Spec, current.Spec) || current.Generation != vm.Generation || !reflect.DeepEqual(crd.Spec, lastCRD.Spec) || latest.State().Active != nil || latest.State().Migration != nil {
		return nil, resourceguard.ErrUnknown
	}
	raw, err := json.Marshal(current.Spec)
	if err != nil {
		return nil, err
	}
	return &MigrationSourcePreflight{ProtocolVersion: 1, Migration: vmv1.DSGAObjectReference{Name: crd.Name, UID: string(crd.UID)}, VMGeneration: current.Generation, FrozenVMSpecSHA256: vmguard.SourceDigest(raw), RootStableSHA256: rootSHA, Root: rootAfter, PG: pgAfter, LFC: lfcAfter, Runner: *runner, Qualified: false, Missing: []string{"immutable_portable_execution_profile", "independent_source_and_target_platform_qualification"}}, nil
}
