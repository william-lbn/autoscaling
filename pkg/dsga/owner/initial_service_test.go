package owner

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/stretchr/testify/require"

	"k8s.io/apimachinery/pkg/api/resource"
	kubefake "k8s.io/client-go/kubernetes/fake"
	coordclient "k8s.io/client-go/kubernetes/typed/coordination/v1"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/budgetclaims"
	"github.com/neondatabase/autoscaling/pkg/dsga/compute"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
)

// 仅PG协议peer；管理客户端、原预算生产/SDK/WAL/Runner/Host执行真实代码。
// 当前门禁状态随setter变化且所有接口取同点快照，不能用静态闭门假象掩盖
// 写后预算检查。PG/root/平台及Kube/QMP仍是显式夹具，不外推Linux物理证明。
type initialServicePG struct {
	mu                          sync.Mutex
	request                     control.Request
	before, after               control.SharedCostResponse
	resized                     bool
	gate                        *control.AdmissionRequest
	posts, queries, resizePosts int
	loseBefore, loseAfter       bool
	store                       *journal.Store
	// 新PG已派发接管窗口单独启用；旧首次/取消矩阵保持原响应行为。
	loseResize    bool
	resizeReceipt *control.ControlResponse
	resizeQueries int
	// 仅终态恢复组合注入历史查询不可达，原写入及WAL证据保持不变。
	rejectResizeQuery bool
	// 只在新增安全组合中安排原开放已发送、审计前来源漂移。
	// hook在peer锁外运行，不伪造生产WAL/关闭结果。
	afterOpen func()
	// 仅新容量竞态组合在原关闭WAL确认后、setter到达前提交原Resize。
	// 由peer锁外调用；生产代码仍必须识别Stale并写独立接续WAL。
	beforeClose    func()
	drainClients   uint32
	leaseDeadline  control.Uint64
	leaseRenewals  int
	leaseReject    bool
	leaseExpired   bool
	leaseTimeoutMS int
	// 仅续租竞态测试在真实Native observe到达后、peer锁外改变来源。
	leaseClock            func() control.Uint64
	leaseWindow           control.Uint64
	budgetMemoryReads     int
	leaseAuditSharedReads int
	beforeLeaseObserve    func()
	rearmFixture          *serviceRearmPG
	reopenFixture         *serviceReopenPG
}

func (p *initialServicePG) shared() control.SharedCostResponse {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.current()
}

func (p *initialServicePG) current() control.SharedCostResponse {
	if p.leaseClock != nil && p.leaseDeadline != 0 && p.leaseClock() >= p.leaseDeadline {
		p.leaseExpired = true
	}
	s := p.before
	if p.resized {
		s = p.after
	}
	if p.gate != nil {
		s.Observed.AdmissionOpen, s.Observed.AdmissionRevision = p.gate.Open, p.gate.Revision
	}
	if p.leaseExpired {
		s.Observed.AdmissionOpen = false
	}
	return s
}

func (p *initialServicePG) faults(before, after bool) {
	p.mu.Lock()
	p.loseBefore, p.loseAfter = before, after
	p.mu.Unlock()
}

func (p *initialServicePG) counts() (int, int, int) {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.posts, p.queries, p.resizePosts
}

// 同一 PG boot 的有限租约跨多次调容保留期限；核对当次容量和门禁代次。
func (p *initialServicePG) serveLease(t *testing.T, w http.ResponseWriter, r *http.Request, current func() control.SharedCostResponse) {
	t.Helper()
	var request control.AdmissionLeaseRequest
	require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
	if request.Action == "observe" && p.beforeLeaseObserve != nil {
		p.beforeLeaseObserve()
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.leaseReject {
		w.WriteHeader(http.StatusServiceUnavailable)
		return
	}
	if p.leaseDeadline == 0 {
		p.leaseDeadline = 1000000000
	}
	s := current().Observed
	renewed := !p.leaseExpired && request.Action == "renew" && request.ExpectedDeadlineNS == p.leaseDeadline && request.ExpectedCapacityGeneration == s.CapacityGeneration && request.ExpectedAdmissionRevision == s.AdmissionRevision && request.IssuerEpoch == s.IssuerFloorEpoch
	if renewed {
		p.leaseDeadline++
		p.leaseRenewals++
	}
	timeout := p.leaseTimeoutMS
	if timeout == 0 {
		timeout = 30000
	}
	pgReply(w, control.AdmissionLeaseResponse{ProtocolVersion: 1, VMShrinkPermit: false, Expired: p.leaseExpired, Request: request, Armed: true, Renewed: renewed, DeadlineNS: p.leaseDeadline, LeaseEpoch: s.IssuerFloorEpoch, TimeoutMS: timeout, Observed: s})
}

func (p *initialServicePG) serve(t *testing.T, w http.ResponseWriter, r *http.Request) {
	t.Helper()
	if p.serveRearmFixture(t, w, r) {
		return
	}
	if p.serveReopenFixture(t, w, r) {
		return
	}
	switch r.URL.Path {
	case "/dsg/v1/admission/lease":
		p.serveLease(t, w, r, p.current)
		return
	case "/dsg/v1/budget/shared":
		p.mu.Lock()
		p.leaseAuditSharedReads++
		p.mu.Unlock()
		pgReply(w, p.shared())
		return
	case "/dsg/v1/suspension/drain":
		require.Equal(t, http.MethodPost, r.Method)
		var close control.AdmissionRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&close))
		require.False(t, close.Open)
		p.mu.Lock()
		current, clients := p.current().Observed, p.drainClients
		p.mu.Unlock()
		require.Equal(t, current.Instance, close.Instance)
		require.Equal(t, current.AdmissionRevision, close.Revision)
		require.Equal(t, current.CapacityGeneration, close.ExpectedCapacityGeneration)
		closed := !current.AdmissionOpen
		work := control.WorkResponse{ProtocolVersion: 1, WorkAPIVersion: 2, ClientProcesses: clients, IdleClients: clients,
			ObserverExcluded: true, ForegroundIdle: closed, Observed: current}
		connections := control.ConnectionResponse{ProtocolVersion: 1, ConnectionAPIVersion: 1, Enabled: true,
			RequestedSerial: 2, AppliedSerial: 2, RequestedOpen: !closed, AppliedOpen: !closed,
			Acknowledged: true, PrivateManagementReady: true, PublicConnectionsBlocked: closed, Work: work}
		pgReply(w, control.PreparedResponse{ProtocolVersion: 1, PreparedAPIVersion: 1, RuntimePreparesBlocked: closed, Connections: connections})
		return
	case "/dsg/v1/admission/continue-close", "/dsg/v1/admission/continue-close/status":
		p.serveClosureContinuation(t, w, r)
		return
	case "/dsg/v1/admission/close-original", "/dsg/v1/admission/close-original/status":
		p.serveInitialClosure(t, w, r)
		return
	case "/dsg/v1/resize":
		var request control.Request
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		require.Equal(t, p.request, request)
		require.Equal(t, journal.Unconfirmed, budgetStep(t, p.store, journal.ResizePG).Phase)
		response := pgResponse(t, request)
		p.mu.Lock()
		p.resized = true
		p.resizePosts++
		s := p.current().Observed
		p.mu.Unlock()
		response.Observed = s
		*response.Receipt.Result = s
		p.mu.Lock()
		p.resizeReceipt = &response
		lose := p.loseResize
		p.loseResize = false
		p.mu.Unlock()
		if lose {
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		pgReply(w, response)
		return
	case "/dsg/v1/resize/status", "/dsg/v1/resize/cancel":
		var query control.Query
		require.NoError(t, json.NewDecoder(r.Body).Decode(&query))
		p.mu.Lock()
		defer p.mu.Unlock()
		require.Equal(t, p.request.Key, query.Key)
		if p.rejectResizeQuery {
			p.resizeQueries++
			w.WriteHeader(http.StatusServiceUnavailable)
			return
		}
		require.NotNil(t, p.resizeReceipt, "查询不能凭当前数值补造原PG终态")
		response := *p.resizeReceipt
		response.Observed = p.current().Observed
		response.Receipt.Disposition = control.ReceiptReplayed
		if r.URL.Path == "/dsg/v1/resize/cancel" {
			response.Receipt.Disposition = control.ReceiptTooLate
		}
		p.resizeQueries++
		pgReply(w, response)
		return
	case "/dsg/v1/admission", "/dsg/v1/admission/status":
		var request control.AdmissionRequest
		require.NoError(t, json.NewDecoder(r.Body).Decode(&request))
		query := r.URL.Path == "/dsg/v1/admission/status"
		if !query {
			s, err := p.store.Load(r.Context())
			require.NoError(t, err)
			if c := s.State().ServiceClosure; c != nil {
				require.Equal(t, journal.Unconfirmed, c.Phase)
				require.Equal(t, c.Request, request, "异常关闭setter之前须有完整原关闭WAL")
			} else if s.State().InitialHeld != nil && s.State().InitialHeld.Admission != nil && s.State().Active == nil {
				a := s.State().InitialHeld.Admission
				require.Equal(t, journal.Unconfirmed, a.Phase)
				var c budget.InitialAdmissionCommand
				require.NoError(t, json.Unmarshal(a.Command, &c))
				require.Equal(t, c.Request, request, "真实首次setter之前必须有原完整WAL")
			} else if active := s.State().Active; active != nil && active.Cleanup != nil {
				boundary, err := s.State().CleanupServiceForClosure()
				require.NoError(t, err)
				require.Equal(t, journal.Unconfirmed, active.Cleanup.Phase)
				require.Equal(t, &request, boundary.Admission, "原Cleanup独立开放必须先于setter写前持久")
			} else if s.State().Active != nil && s.State().Active.Request.Kind == control.Shrink && !request.Open {
				step := budgetStep(t, p.store, journal.Quiesce)
				require.Equal(t, journal.Unconfirmed, step.Phase)
				var command budget.QuiesceCommand
				require.NoError(t, json.Unmarshal(step.Command, &command))
				require.Equal(t, command.Close, request, "原Quiesce完整关闭必须先于setter写前持久")
			} else {
				require.Equal(t, journal.Unconfirmed, budgetStep(t, p.store, journal.ResumeAdmission).Phase)
			}
		}
		if !query && !request.Open {
			p.mu.Lock()
			hook := p.beforeClose
			p.beforeClose = nil
			p.mu.Unlock()
			if hook != nil {
				hook()
			}
		}
		p.mu.Lock()
		disposition := control.AdmissionApplied
		if query {
			p.queries++
			disposition = control.AdmissionNotFound
			if p.gate != nil && *p.gate == request {
				disposition = control.AdmissionReplayed
			} else if p.gate != nil && p.gate.Revision > request.Revision {
				disposition = control.AdmissionResultExpired
			}
		} else {
			p.posts++
			if p.loseBefore {
				p.loseBefore = false
				p.mu.Unlock()
				w.WriteHeader(503)
				return
			}
			if request.ExpectedCapacityGeneration != p.current().Observed.CapacityGeneration && (p.gate == nil || *p.gate != request) {
				disposition = control.AdmissionStale
			} else {
				if p.gate != nil && *p.gate != request {
					require.Equal(t, p.gate.Revision+1, request.Revision)
				}
				original := request
				p.gate = &original
			}
		}
		s := p.current().Observed
		lose := !query && p.loseAfter
		if !query {
			p.loseAfter = false
		}
		p.mu.Unlock()
		if !query && request.Open && p.afterOpen != nil {
			p.afterOpen()
		}
		if lose {
			w.WriteHeader(503)
			return
		}
		hash, err := request.ContextSHA256()
		require.NoError(t, err)
		pgReply(w, control.AdmissionResponse{ProtocolVersion: 1, VMShrinkPermit: false, Request: request, Disposition: disposition, ContextSHA256: hash, Observed: s})
		return
	default:
		t.Errorf("unexpected initial PG route %s", r.URL.Path)
		w.WriteHeader(500)
	}
}

func initialAndGrowQualification(t *testing.T, ctx context.Context, client *kubefake.Clientset, root *guestRootFixture, p budget.Prepared, extra ...budget.QualifiedTarget) budget.QualificationSource {
	t.Helper()
	birth, ref, _, err := vmguard.ReadPublished(ctx, client.CoreV1(), binding(), nil)
	require.NoError(t, err)
	identityRaw, err := json.Marshal(birth.Identity)
	require.NoError(t, err)
	root.mu.Lock()
	bootstrap := root.view.Bootstrap
	root.mu.Unlock()
	bootstrapRaw, err := json.Marshal(bootstrap)
	require.NoError(t, err)
	q := budget.PlatformQualification{ProtocolVersion: 1, Identity: p.Identity, Incarnation: binding().Incarnation, ReportID: "explicit-initial-and-grow-platform-fixture", RootBootstrapSHA256: vmguard.SourceDigest(bootstrapRaw), RunnerBirth: ref, RunnerIdentitySHA256: vmguard.SourceDigest(identityRaw), RunnerPodName: p.RunnerPodName, RunnerPodUID: birth.Identity.RunnerPodUID, RunnerRestartCount: 0, NodeName: "node-one", NodeUID: birth.Identity.NodeUID, HoldUntilExplicitSettlement: true, Targets: []budget.QualifiedTarget{
		{VMMemoryBytes: 512 << 20, GuestUsableMemoryBytes: 480 << 20, Limits: bootstrap.Limits, SystemOutsidePGBytes: 24 << 20, TransitionBytes: 4 << 20, SafetyBytes: 4 << 20},
		{VMMemoryBytes: p.Request.TargetVMMemoryBytes, GuestUsableMemoryBytes: p.GuestUsableMemoryBytes, Limits: p.Limits, SystemOutsidePGBytes: p.SystemOutsidePG.UpperBytes, TransitionBytes: p.Transition.UpperBytes, SafetyBytes: p.Safety.UpperBytes},
	}}
	if len(extra) > 0 {
		// 仅新自动缩VM组合显式加入中间规格；这些数字仍是独立平台peer
		// 输入，不按占用/比例在运行时补资格，也不改变旧组合的目标集合。
		q.Targets = append(q.Targets, extra...)
		sort.Slice(q.Targets, func(i, j int) bool { return q.Targets[i].VMMemoryBytes < q.Targets[j].VMMemoryBytes })
	}
	require.NoError(t, q.Validate())
	raw, err := json.Marshal(q)
	require.NoError(t, err)
	qref := vmReservation(t, client, "initial-and-grow-qualified-platform", budgetclaims.QualificationKind, q)
	return budget.QualificationSource{Claim: qref, SHA256: vmguard.SourceDigest(raw)}
}

func TestProductionInitialServiceThenGrowUsesOriginalSourcesAndUnknownRecovery(t *testing.T) {
	productionInitialService(t, "grow")
}

func TestProductionNormalCompletionRechecksSourcesAndRecoversLostFinish(t *testing.T) {
	productionInitialService(t, "auto-finish")
}

func TestProductionInitialHostAndUndispatchedCancelKeepOriginalPlacement(t *testing.T) {
	productionInitialService(t, "host")
}

func TestProductionInitialCancelledGrowRecoversActualBudgetAndSuccessor(t *testing.T) {
	productionInitialService(t, "cancel")
}

// Prepare与Host已有真实持久效果，但VM从未Start。复用后续故障/重建/
// Host结清/完整Grow/下一Prepare组合，不能靠制造NoEffect来走旧恢复路径。
func TestProductionInitialCancelBeforeVMRecoversActualBudgetAndSuccessor(t *testing.T) {
	productionInitialService(t, "cancel-before-vm")
}

// 不是手改Model.Owner：旧Session必须真正退出选主循环，另一Elector经
// 同一Lease UID/RV接管；全部后续领域调用使用其正式创建的新Session。
func TestProductionInitialOwnerTransferCancelsOriginalVMAndCompletesSuccessor(t *testing.T) {
	productionInitialService(t, "owner-transfer")
}

func TestProductionInitialOwnerTransferObservesLostVMReplyAndRecoversActualCapacity(t *testing.T) {
	productionInitialService(t, "owner-transfer-after-vm")
}

func TestProductionInitialOwnerTransferObservesLostPGReplyAndSettlesActualBudget(t *testing.T) {
	productionInitialService(t, "owner-transfer-after-pg")
}

func TestProductionInitialOwnerTransferObservesLostGuestReplyWithoutSendingPG(t *testing.T) {
	productionInitialService(t, "owner-transfer-after-guest")
}

func TestProductionInitialOwnerTransferCancelsUnreceivedGuestAndSettlesActualBudget(t *testing.T) {
	productionInitialService(t, "owner-transfer-before-guest-delivery")
}

// 仅同包串行test桥：句柄来自原完整生产前驱，不提供事实或生产许可。
// hook可在原首次准入、GuestReady前或原Grow已逐步完成后调用；B测试通过原C
// AdvanceWithAudit取得真正pre Planned/post Unconfirmed回调，不手填WAL。
// 参数局部传递，不使用全局hook，旧mode/调用保持nil行为。
type initialServiceFixtureHook func(*testing.T, context.Context, *ownerAPI, *journal.Store, *kubefake.Clientset, coordclient.CoordinationV1Interface, *Session, *ResourceWorker, *PGWorker, compute.Config, budget.QualificationSource, *initialServicePG, *guestRootFixture, *vmguard.Runner, *vmQMPPeer, control.Request) bool

func productionInitialService(t *testing.T, mode string) {
	productionInitialServiceWithFixtureHook(t, mode, nil)
}
func productionInitialServiceWithFixtureHook(t *testing.T, mode string, fixtureHook initialServiceFixtureHook) {
	t.Helper()
	policy := control.AdmissionPolicyLease
	if mode == "service-diagnostic-idle-reobserve-budget" {
		policy = control.AdmissionPolicyEnforcedBudget
	}
	if mode == "enforced-budget-host-publication" {
		policy = control.AdmissionPolicyEnforcedBudget
		mode = "host-publication-wait"
	}
	enforcedRecovery := strings.HasPrefix(mode, "enforced-budget-recovery-")
	if enforcedRecovery {
		policy = control.AdmissionPolicyEnforcedBudget
	}
	guestFixtureMode := fixtureHook != nil && (mode == "guest-service-audit-grow" || mode == "guest-service-audit-shrink")
	hostPublicationWaitMode := fixtureHook != nil && mode == "host-publication-wait"
	// 同一完整自动组合显式追加AS来源；不改变旧夹具事实或以peer冒充Linux硬限。
	pgInflightMode := strings.HasPrefix(mode, "pg-inflight-audit-")
	finiteAddressSpace := mode == "automatic-policy-as"
	if finiteAddressSpace {
		mode = "automatic-policy"
	}
	expiredRetry := strings.HasPrefix(mode, "service-retry-expired-")
	committedExpiry := mode == "resume-safety-recover-expired" || mode == "finalize-safety-recover-expired"
	normalEligibilityMode := mode == "automatic-normal-eligibility"
	normalPrepareMode := strings.HasPrefix(mode, "normal-prepare-equal-")
	automaticMode := normalPrepareMode || normalEligibilityMode || mode == "cleanup-safety-recover-automatic" || mode == "finalize-safety-recover-automatic" || mode == "resume-safety-recover-automatic" || mode == "service-retry-expired-automatic" || mode == "automatic-policy" || mode == "service-lifecycle-first-unknown-automatic" || mode == "service-retry-first-unknown-automatic"
	ownerTransfer := strings.HasPrefix(mode, "owner-transfer")
	committedCompletionTransfer := mode == "resume-safety-recover-complete-takeover"
	finalizationTransfer := strings.HasPrefix(mode, "finalize-safety-recover-") && strings.HasSuffix(mode, "takeover")
	finalizationCancel := mode == "finalize-safety-recover-planned-unchanged-takeover"
	pgRecovery := strings.HasPrefix(mode, "pg-safety-recover-")
	vmRecovery := strings.HasPrefix(mode, "vm-safety-recover-")
	actualRecovery := strings.HasPrefix(mode, "actual-safety-recover-")
	actualShrinkRecovery := mode == "actual-shrink-recover" || guestFixtureMode && mode == "guest-service-audit-shrink"
	hostServiceClosure := strings.HasPrefix(mode, "host-service-closure")
	retainedService := strings.HasPrefix(mode, "retained-safety-")
	retainedInitial := strings.HasPrefix(mode, "retained-safety-initial-")
	retainedCapacity := strings.HasPrefix(mode, "retained-safety-capacity-")
	retainedFinalized := strings.HasPrefix(mode, "retained-safety-finalized-")
	actualLatePG := actualRecovery && strings.Contains(mode, "pg-late-commit")
	pgRecoveryTransfer := pgRecovery && (strings.Contains(mode, "unreceived") || strings.Contains(mode, "expired") || strings.Contains(mode, "takeover"))
	closureTransfer := enforcedRecovery || strings.HasPrefix(mode, "lifecycle-lease-") || strings.HasPrefix(mode, "lifecycle-sequence-") || strings.HasPrefix(mode, "recovery-fence-") || (retainedCapacity || actualRecovery || vmRecovery) && strings.HasSuffix(mode, "takeover") || pgRecoveryTransfer || strings.HasPrefix(mode, "guest-safety-recover-") && strings.HasSuffix(mode, "takeover") || mode == "cleanup-safety-recover-complete-takeover" || finalizationTransfer || committedExpiry || committedCompletionTransfer || strings.HasPrefix(mode, "closure-transfer-") || mode == "initial-safety-transfer" || mode == "resume-safety-transfer" || mode == "resume-safety-planned-transfer" || mode == "finalize-safety-transfer" || mode == "active-safety-vm-unknown-transfer" || mode == "active-safety-pg-transfer" || mode == "cleanup-safety-transfer"
	pgSafety := actualLatePG || strings.HasPrefix(mode, "active-safety-pg-") || pgRecovery
	guestRecovery := strings.HasPrefix(mode, "guest-safety-recover-")
	guestRecoveryUnreceived := guestRecovery && strings.Contains(mode, "unreceived")
	pgTakeover := mode == "owner-transfer-after-pg"
	unreceivedGuest := mode == "owner-transfer-before-guest-delivery"
	guestTakeover := mode == "owner-transfer-after-guest" || unreceivedGuest
	cancelled := mode == "cancel" || mode == "cancel-before-vm" || ownerTransfer && !pgTakeover && !guestTakeover
	api, store, coord := newAPI(t)
	client := vmCore(t)
	switch mode {
	case "host", "host-service-closure-seal", "actual-safety-recover-vm-planned", "retained-safety-capacity-planned-takeover", "retained-safety-finalized-completed-bound-scheduler":
		// 当前 Scheduler 必须从出生前就持有精确 Pod floor；不在恢复中迁移旧 managed 账本。
		initializeOwnerSchedulerPodFloor(t, client)
	}
	api.mu.Lock()
	api.hostCoord = client.CoordinationV1()
	cpuMode := vmv1.CpuScalingModeSysfs
	api.vm.Spec.CpuScalingMode = &cpuMode
	api.vm.Spec.ServiceAccountName = "dsga-runner-test"
	api.vm.Spec.Guest.MemorySlotSize = *resource.NewQuantity(256<<20, resource.BinarySI)
	api.vm.Spec.Guest.MemorySlots.Min = 2
	api.vm.Spec.Guest.MemorySlots.Max = 8
	api.vm.Spec.Guest.MemorySlots.Use = 2
	api.vm.Status.Node = "node-one"
	api.vm.Status.MemorySize = resource.NewQuantity(512<<20, resource.BinarySI)
	api.mu.Unlock()
	// Mac默认临时目录可能超出Unix socket路径上限，保留其短路径；
	// Linux使用真实/tmp，不在目标机制造Mac专属/private/tmp目录。
	tempBase := "/tmp"
	if runtime.GOOS == "darwin" {
		tempBase = "/private/tmp"
	}
	dir, err := os.MkdirTemp(tempBase, "dsga-first-")
	require.NoError(t, err)
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	runner, err := vmguard.Initialize(context.Background(), store, client.CoreV1(), coord, vmguard.Config{StateDir: dir, PodName: "runner", PodUID: "runner-uid", NodeName: "node-one", MinimumBytes: 512 << 20, MaximumBytes: 2 << 30})
	require.NoError(t, err)
	root, resourceConfig := guestRoot(t, store)
	qualifiedRootFixture(root)
	root.mu.Lock()
	root.view.Actual.GuestMemTotalBytes = 480 << 20
	if normalPrepareMode {
		root.view.Bootstrap.Limits.MemoryMaxBytes = 256 << 20
		root.view.Actual.MemoryMaxBytes = 256 << 20
		if strings.HasSuffix(mode, "supported") {
			root.view.NormalQuotaProtocolVersion = 1
		}
	}
	if finiteAddressSpace {
		root.view.Bootstrap.Limits.AddressSpaceMaxBytes = 512 << 20
		root.view.Birth.AddressSpaceMaxBytes = 512 << 20
		root.view.Actual.AddressSpace = &resourceguard.AddressSpaceEvidence{Processes: 5, MaxHardBytes: 512 << 20, MaxVirtualBytes: 128 << 20, Irreversible: true}
	}
	if strings.HasPrefix(mode, "active-safety-quiesce-") {
		// 新Quiesce组合保留80MiB原PG成本，初始normal64MiB不足以
		// 形成合法Prepare。首次绑定前即固定128MiB，原bootstrap、
		// 资格、永久头和真实读取保持一致；不在运行中补大限额。
		root.view.Bootstrap.Limits.MemoryMaxBytes = 128 << 20
		root.view.Actual.MemoryMaxBytes = 128 << 20
	}
	root.mu.Unlock()
	args := runner.QMPArguments()
	qmp := &vmQMPPeer{mu: sync.Mutex{}, uuid: args[1], minimum: 512 << 20, maximum: 2 << 30, actual: 512 << 20, writes: 0, lose: false, onResize: func(actual uint64) {
		require.Equal(t, journal.Unconfirmed, budgetStep(t, store, journal.ResizeVM).Phase)
		root.mu.Lock()
		root.view.Actual.GuestMemTotalBytes = control.Uint64(actual - (256 << 20))
		root.mu.Unlock()
		api.mu.Lock()
		api.vm.Status.MemorySize = resource.NewQuantity(int64(actual), resource.BinarySI)
		api.vmVersion++
		api.vm.ResourceVersion = fmt.Sprintf("initial-grow-rv-%d", api.vmVersion)
		api.mu.Unlock()
	}}
	vmPeer(t, filepath.Join(dir, "qmp.sock"), qmp)
	elector, err := New(coord, store, DefaultOptions())
	require.NoError(t, err)
	deadline := 2 * time.Minute
	if mode == "enforced-budget-recovery-automatic-idle-root" || mode == "enforced-budget-recovery-cache-idle-root" {
		// Include the authentic bounded failed Root reads and complete recovery.
		deadline = 4 * time.Minute
	}
	if cancelled {
		// 本组合现在除首次服务、取消回收、后继Grow和下一次Prepare外，
		// 还会通过正式 ReopenService -> CompleteServiceReopen 完成一次安全恢复。
		// Linux CI 的 -race 分片已实测在 180.46 秒恰好耗尽原三分钟父上下文，
		// 随后 Kube client rate limiter 仅因父 context 过期返回 deadline exceeded。
		// 这里只把组合测试总上限扩到五分钟；生产请求 deadline、Kube 限流、
		// Lease、单轮恢复期限以及 Root/Host/Runner 的安全门均保持原值。
		deadline = 5 * time.Minute
	}
	if automaticMode || strings.HasPrefix(mode, "service-lifecycle-") || strings.HasPrefix(mode, "service-retry-") {
		// 在途永久头/Prepare/Host的正式来源预审增加了受Kube客户端
		// 限流的只读请求；完整Grow→Shrink曾在原三分钟总期限耗尽。
		// 仅扩大组合测试总期限，保留生产限流、请求期限和选主续租。
		deadline = 5 * time.Minute
	}
	if strings.HasPrefix(mode, "service-retry-") {
		// 本批组合增加原开放→异常再关闭→再次来源审计和SDK重建，
		// 仅扩大测试总期限；生产请求、Kube限流和选主期限不变。
		deadline = 7 * time.Minute
	}
	if ownerTransfer || closureTransfer || expiredRetry {
		// 实测包含原30秒Lease失效等待的完整组合为175.53秒，
		// 总期限留出race调度余量；不改各生产请求或30/20/2秒租约。
		deadline = 4 * time.Minute
	}
	if actualRecovery {
		// 新组合追加完整独立预算/开放、Host结清及一个后继正常请求。
		// 仅给测试总期限留余量，生产单轮请求、限流和Lease均不变。
		deadline = 4 * time.Minute
	}
	if actualShrinkRecovery || retainedService || mode == "owner-transfer" {
		// 独立新根串联正常Grow真实前驱及Shrink实际恢复；仅扩大
		// 整体测试上限，不改生产请求、Kube限流或Lease时限。
		// 初始 Owner 接管同样经历原 Lease、原 VM 结算与后继完整预算，
		// Linux race 夹具在四分钟后仍可能处于后继 finalize_budget。
		deadline = 6 * time.Minute
	}
	if strings.Contains(mode, "completed-bound") {
		// Linux race实测本根含普通成功前驱、独立恢复和完整2048后继，
		// 每次完整来源审计19～27秒；单RPC/Lease保持不变。后继组合动作
		// 另有有界测试预算，始终受本总期限约束，不用no-op减掉真实后继。
		deadline = 8 * time.Minute
	}
	if guestFixtureMode {
		deadline = 10 * time.Minute
	}
	if pgInflightMode {
		deadline = 9 * time.Minute
	}
	ctx, cancel := context.WithTimeout(context.Background(), deadline)
	defer cancel()
	run := elector.Run
	var transfer *businessOwnerTransfer
	if ownerTransfer || closureTransfer || expiredRetry {
		transfer = newBusinessOwnerTransfer(t, api, coord, store, resourceConfig)
		transfer.effectBeforeTakeover = mode == "owner-transfer-after-vm" || pgTakeover || guestTakeover
		if pgTakeover {
			transfer.takeoverAction = journal.ResizePG
		} else if guestTakeover {
			transfer.takeoverAction = journal.GuestReady
		}
		run = transfer.run
	}
	err = run(ctx, func(ctx context.Context, session *Session) error {
		resources, err := session.NewResourceWorker(ctx, resourceConfig)
		require.NoError(t, err)
		defer resources.CloseIdleConnections()
		request := pgRequest(t, session.Actor())
		if pgInflightMode {
			request.DeadlineUnixMillis = control.Uint64(time.Now().Add(8 * time.Minute).UnixMilli())
			if strings.HasSuffix(mode, "-deadline") {
				request.DeadlineUnixMillis = control.Uint64(time.Now().Add(90 * time.Second).UnixMilli())
			}
		}
		if automaticMode || actualShrinkRecovery {
			request.TargetVMMemoryBytes = 2 << 30
		}
		p, before := preparedGuest(t, request, root.view.Identity)
		p.Limits.PidsMaxTasks = 128
		p.Limits.AddressSpaceMaxBytes = root.view.Bootstrap.Limits.AddressSpaceMaxBytes
		p.Limits.SystemMemoryMaxBytes = 16 << 20
		if actualRecovery && strings.Contains(mode, "guest-unreceived") {
			// 只给新组合固定不同规格的真实平台peer输入：启动Outside32MiB，
			// 扩大后40MiB。Guest取消后Root仍原32MiB声明，独立预算必须
			// 取actual VM的原40MiB资格，不能因旧normal改借小VM来源。
			p.SystemOutsidePG.UpperBytes = 32 << 20
			p.Limits.OutsideUpperBytes = 40 << 20
		}
		after := before
		after.Observed = pgResponse(t, request).Observed
		after.CurrentMainAndArraysUpperBytes = after.StartupMainUpperBytes
		for _, a := range after.Observed.Arrays {
			after.CurrentMainAndArraysUpperBytes += a.CommittedUpperBytes
		}
		pg := &initialServicePG{mu: sync.Mutex{}, request: request, before: before, after: after, resized: false, gate: nil, posts: 0, queries: 0, resizePosts: 0, loseBefore: false, loseAfter: false, store: store, loseResize: false, resizeReceipt: nil, resizeQueries: 0, afterOpen: nil, beforeClose: nil, leaseDeadline: 0, leaseRenewals: 0, leaseReject: false, leaseExpired: false, leaseTimeoutMS: 0, rearmFixture: nil, reopenFixture: nil}
		var inflightPeer *pgInflightServicePeer
		if pgInflightMode {
			inflightPeer = newPGInflightServicePeer(pg)
		}
		var nativeFence http.HandlerFunc
		if inflightPeer != nil && strings.HasSuffix(mode, "-upstream-expired") {
			nativeFence = inflightPeer.expiryFence(t)
		}
		if transfer != nil {
			nativeFence = pg.ownerFence(t)
			if mode == "closure-transfer-native-expiry-fence-unknown" {
				nativeFence = nativeExpiryFenceFailures(t, pg, nativeFence)
			}
		}
		config := pgConfigWithPolicy(t, request, policy, func(w http.ResponseWriter, r *http.Request) {
			if policy == control.AdmissionPolicyEnforcedBudget {
				switch r.URL.Path {
				case "/dsg/v1/memory":
					pg.mu.Lock()
					pg.budgetMemoryReads++
					observed := pg.current().Observed
					pg.mu.Unlock()
					pgReply(w, control.MemoryResponse{ProtocolVersion: 1, Observed: observed})
					return
				case "/dsg/v1/admission/lease", "/dsg/v1/admission/lease/rearm/status":
					t.Errorf("硬预算 boot 不接受有限租期 RPC")
					w.WriteHeader(http.StatusBadRequest)
					return
				}
			}
			if inflightPeer != nil && inflightPeer.serve(t, w, r) {
				return
			}
			if actualLatePG && r.URL.Path == "/dsg/v1/resize" {
				// 原POST已经到达但返回未知，原执行的效果稍后才在关闭
				// 确认后提交。只模拟明确协议peer中的原执行，不补外层
				// Completed、不生成第二条Resize请求。
				var original control.Request
				require.NoError(t, json.NewDecoder(r.Body).Decode(&original))
				require.Equal(t, request, original)
				require.Equal(t, journal.Unconfirmed, budgetStep(t, store, journal.ResizePG).Phase)
				pg.mu.Lock()
				pg.resizePosts++
				pg.mu.Unlock()
				w.WriteHeader(http.StatusServiceUnavailable)
				return
			}
			if (actualRecovery || retainedCapacity) && r.URL.Path == "/dsg/v1/resize/status" {
				pg.mu.Lock()
				unreceived := pg.resizeReceipt == nil
				current := pg.current().Observed
				pg.mu.Unlock()
				if actualLatePG && strings.HasSuffix(mode, "-expired") && current.Operation != nil && current.Operation.Key != request.Key {
					// 仅新窗口显式推进同容量较新原生终态后，原Key缓存
					// 已淘汰。外层保存的完整终态不因此降级成隔离Unknown。
					var query control.Query
					require.NoError(t, json.NewDecoder(r.Body).Decode(&query))
					require.Equal(t, request.Key, query.Key)
					pgReply(w, control.ControlResponse{ProtocolVersion: 1, VMShrinkPermit: false, Receipt: control.Receipt{Key: query.Key, Disposition: control.ReceiptResultExpired, HasResult: false, Result: nil}, Observed: current})
					return
				}
				if unreceived {
					var query control.Query
					require.NoError(t, json.NewDecoder(r.Body).Decode(&query))
					require.Equal(t, request.Key, query.Key)
					disposition := control.ReceiptNotFound
					if current.IssuerFloorEpoch > query.Key.IssuerEpoch {
						disposition = control.ReceiptStale
					}
					pgReply(w, control.ControlResponse{ProtocolVersion: 1, VMShrinkPermit: false, Receipt: control.Receipt{Key: query.Key, Disposition: disposition, HasResult: false, Result: nil}, Observed: current})
					return
				}
			}
			if pgRecovery && (strings.Contains(mode, "unreceived") || strings.Contains(mode, "expired")) && r.URL.Path == "/dsg/v1/resize/status" {
				var query control.Query
				require.NoError(t, json.NewDecoder(r.Body).Decode(&query))
				require.Equal(t, pg.request.Key, query.Key)
				pg.mu.Lock()
				pg.resizeQueries++
				current := pg.current().Observed
				pg.mu.Unlock()
				disposition := control.ReceiptResultExpired
				if strings.Contains(mode, "unreceived") {
					disposition = control.ReceiptNotFound
				}
				if current.IssuerFloorEpoch > request.Key.IssuerEpoch {
					disposition = control.ReceiptStale
				}
				pgReply(w, control.ControlResponse{ProtocolVersion: 1, VMShrinkPermit: false, Receipt: control.Receipt{Key: query.Key, Disposition: disposition, HasResult: false, Result: nil}, Observed: current})
				return
			}
			if (automaticMode || mode == "runtime-selection") && r.URL.Path == "/dsg/v1/work/state" {
				serveAutomaticWork(w, pg)
				return
			}
			pg.serve(t, w, r)
			// 只在新序列组合观察真实open setter返回前的Tick；原peer字段默认nil。
			if strings.HasPrefix(mode, "lifecycle-sequence-") && r.URL.Path == "/dsg/v1/admission" {
				pg.mu.Lock()
				var hook func()
				if pg.gate != nil && pg.gate.Open {
					hook, pg.afterOpen = pg.afterOpen, nil
				}
				pg.mu.Unlock()
				if hook != nil {
					hook()
				}
			}
		}, nativeFence, func() control.Snapshot { return pg.shared().Observed })
		if pgInflightMode {
			config.Timeout = 2 * time.Minute
		}
		worker, err := session.NewProductionPGWorker(ctx, config, resources, client.CoreV1())
		require.NoError(t, err)
		defer worker.CloseIdleConnections()
		require.NoError(t, runner.Tick(ctx))
		if mode == "initial-qualification-read" {
			verifyInitialQualificationRead(t, ctx, worker, store, request, pg, qmp)
		}
		var extra []budget.QualifiedTarget
		if automaticMode || actualShrinkRecovery {
			extra = []budget.QualifiedTarget{{VMMemoryBytes: 1 << 30, GuestUsableMemoryBytes: 768 << 20, Limits: p.Limits, SystemOutsidePGBytes: 24 << 20, TransitionBytes: 4 << 20, SafetyBytes: 4 << 20}}
		}
		if finalizationCancel || strings.Contains(mode, "completed-bound") {
			// 新取消目标在首次绑定前就具有独立平台资格；不能在取消后
			// 按实际占用补造新规格，或把旧1GiB预算冒充2GiB成功。
			extra = []budget.QualifiedTarget{{VMMemoryBytes: 2 << 30, GuestUsableMemoryBytes: (2 << 30) - (256 << 20), Limits: p.Limits, SystemOutsidePGBytes: 24 << 20, TransitionBytes: 4 << 20, SafetyBytes: 4 << 20}}
		}
		if actualRecovery && strings.HasSuffix(mode, "-consumer") {
			// 仅新永久头消费者组合在原绑定前固定后继2GiB规格，不能
			// 在第一次恢复后临时修改原immutable资格来补目标。
			extra = []budget.QualifiedTarget{{VMMemoryBytes: 2 << 30, GuestUsableMemoryBytes: (2 << 30) - (256 << 20), Limits: p.Limits, SystemOutsidePGBytes: p.SystemOutsidePG.UpperBytes, TransitionBytes: p.Transition.UpperBytes, SafetyBytes: p.Safety.UpperBytes}}
		}
		source := initialAndGrowQualification(t, ctx, client, root, p, extra...)
		rebuild := func() *PGWorker {
			worker.CloseIdleConnections()
			next, err := session.NewProductionPGWorker(ctx, config, resources, client.CoreV1(), source)
			require.NoError(t, err)
			t.Cleanup(next.CloseIdleConnections)
			return next
		}
		worker = rebuild()
		if mode == "runtime-selection" && fixtureHook != nil && fixtureHook(t, ctx, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, request) {
			return nil
		}
		if mode == "initial-qualification-read" {
			// 真实签发来源已经装载，复用原首次开户流程，随后模拟该来源从配置丢失。
			progress, err := worker.Advance(ctx)
			require.NoError(t, err)
			require.Equal(t, pgexec.Recorded, progress)
			unqualified, err := session.NewProductionPGWorker(ctx, config, resources, client.CoreV1())
			require.NoError(t, err)
			defer unqualified.CloseIdleConnections()
			endpoint := unqualified.NewControlEndpoint()
			err = unqualified.Run(ctx, PGLoopOptions{PollInterval: time.Second, Control: endpoint, EnableInFlightGrow: true})
			require.ErrorIs(t, err, ErrServiceSafety)
			return nil
		}
		retryMode := strings.HasPrefix(mode, "service-retry-")
		lifecycleMode := strings.HasPrefix(mode, "service-lifecycle-") || retryMode
		lifecyclePosts := 0
		if lifecycleMode {
			progress, err := worker.Advance(ctx)
			require.NoError(t, err)
			require.Equal(t, pgexec.Recorded, progress)
			unknown := strings.Contains(mode, "first-unknown")
			if unknown {
				pg.faults(false, true)
			}
			_, err = worker.Advance(ctx)
			if unknown {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			predecessor := "normal"
			if unknown {
				predecessor = "first-unknown"
			}
			if retryMode {
				verifyProductionServiceReopen(t, ctx, "source-after-unknown-setter", api, store, session, resources, worker, config, client, source, pg, root)
				if expiredRetry {
					session, resources, worker = verifyProductionReopenLeaseRecovery(t, ctx, strings.TrimPrefix(mode, "service-retry-expired-"), transfer, session, resources, worker, config, client, source, pg, root, runner)
				} else {
					worker = verifyProductionServiceReopenRetry(t, ctx, strings.TrimPrefix(mode, "service-retry-"), api, store, session, resources, worker, config, client, source, pg, root)
				}
			} else {
				verifyProductionServiceReopen(t, ctx, predecessor, api, store, session, resources, worker, config, client, source, pg, root)
				worker = verifyProductionServiceLifecycle(t, ctx, strings.TrimPrefix(mode, "service-lifecycle-"), api, store, session, resources, worker, config, client, source, pg, root)
			}
			if mode != "service-lifecycle-first-unknown-grow" && !automaticMode {
				return nil
			}
			lifecyclePosts, _, _ = pg.counts()
		}
		if strings.HasPrefix(mode, "service-reopen-") {
			progress, err := worker.Advance(ctx)
			require.NoError(t, err)
			require.Equal(t, pgexec.Recorded, progress)
			if mode == "service-reopen-first-unknown" {
				pg.faults(false, true)
			}
			_, err = worker.Advance(ctx)
			if mode == "service-reopen-first-unknown" {
				require.Error(t, err)
			} else {
				require.NoError(t, err)
			}
			verifyProductionServiceReopen(t, ctx, strings.TrimPrefix(mode, "service-reopen-"), api, store, session, resources, worker, config, client, source, pg, root)
			return nil
		}
		if strings.HasPrefix(mode, "normal-quota-control-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			verifyNormalQuotaControlGates(t, ctx, mode, store, worker, pg, root, qmp)
			return nil
		}
		if strings.HasPrefix(mode, "admission-revision-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			verifyAdmissionRevisionRace(t, ctx, strings.TrimPrefix(mode, "admission-revision-"), api, store, worker, pg)
			return nil
		}
		if strings.HasPrefix(mode, "prepare-audited-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			verifyPrepareAuditedLease(t, ctx, strings.TrimPrefix(mode, "prepare-audited-"), api, store, client, session, worker, pg, root)
			return nil
		}

		if strings.HasPrefix(mode, "native-lease-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			if strings.HasPrefix(mode, "native-lease-call-scope") {
				verifyNativeCallScopeCachedToken(t, ctx, mode == "native-lease-call-scope-static", api, session, resources, worker, config, client, source, pg)
			} else {
				verifyNativeAdmissionLease(t, ctx, mode, api, store, worker, pg)
			}
			return nil
		}
		if strings.HasPrefix(mode, "initial-safety-") {
			verifyInitialServiceSafety(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root, transfer)
			return nil
		}
		if strings.HasPrefix(mode, "closure-transfer-native-expiry-") {
			verifyNativeAdmissionExpiry(t, ctx, mode, api, store, session, resources, worker, config, client, source, pg, root, transfer, runner)
			return nil
		}
		if strings.HasPrefix(mode, "closure-transfer-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			verifyServiceClosureContinuation(t, ctx, mode, transfer, client, session, resources, worker, config, source, pg, root, runner)
			return nil
		}
		if strings.HasPrefix(mode, "lifecycle-lease-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			if mode == "lifecycle-lease-native-call-scope" {
				verifyNativeCallScopeLifecycle(t, ctx, transfer, session, resources, worker, config, client, source, pg, root, runner)
			} else if strings.HasPrefix(mode, "lifecycle-lease-guard-") {
				verifyAuditedLeaseGuard(t, ctx, strings.TrimPrefix(mode, "lifecycle-lease-guard-"), transfer, session, resources, worker, config, client, source, pg, root, runner)
			} else {
				verifyAuditedLeaseSequence(t, ctx, strings.TrimPrefix(mode, "lifecycle-lease-"), transfer, session, resources, worker, config, client, source, pg, root, runner)
			}
			return nil
		}
		if enforcedRecovery {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			if mode == "enforced-budget-recovery-cache-idle-root" && fixtureHook != nil {
				require.True(t, fixtureHook(t, ctx, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, request))
				return nil
			}
			verifyEnforcedBudgetRecovery(t, ctx, strings.TrimPrefix(mode, "enforced-budget-recovery-"), transfer,
				session, resources, worker, config, client, source, pg, root, runner)
			return nil
		}
		if strings.HasPrefix(mode, "lifecycle-sequence-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			verifyServiceLifecycleSequence(t, ctx, strings.TrimPrefix(mode, "lifecycle-sequence-"), transfer, session, resources, worker, config, client, source, pg, root, runner)
			return nil
		}
		if strings.HasPrefix(mode, "recovery-fence-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			verifySettledRecoveryNativeFence(t, ctx, transfer, session, resources, worker, config, client, source, pg, root, runner)
			return nil
		}
		if strings.HasPrefix(mode, "service-diagnostic-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			if strings.HasPrefix(mode, "service-diagnostic-idle-reobserve-") {
				verifyIdleRootSameSession(t, ctx, store, worker, root, mode)
				return nil
			}
			verifyIdleServiceDiagnostic(t, ctx, store, worker, pg, root)
			return nil
		}
		if strings.HasPrefix(mode, "compute-suspension-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			verifyComputeSuspensionRecovery(t, ctx, mode, store, worker, pg)
			return nil
		}
		if strings.HasPrefix(mode, "service-safety-") {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			verifyIdleServiceClosure(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root)
			return nil
		}
		if mode == "host" {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			verifyInitialHostAndCancel(t, ctx, api, client, coord, store, session, worker, source, pg, request)
			return nil
		}
		var successorHost *hostexec.Publisher
		if lifecycleMode {
			// 已由完整生产恢复链完成首次服务；继续原预算Grow，无重复初开。
		} else if hostPublicationWaitMode || guestFixtureMode || pgInflightMode || strings.HasPrefix(mode, "completion-audit-") || strings.HasPrefix(mode, "vm-audit-") || retainedService || hostServiceClosure || actualShrinkRecovery || actualRecovery || vmRecovery || pgTakeover || guestTakeover || mode == "auto-finish" || automaticMode || strings.HasPrefix(mode, "resume-safety-") || strings.HasPrefix(mode, "finalize-safety-") || strings.HasPrefix(mode, "active-safety-") || strings.HasPrefix(mode, "cleanup-safety-") {
			// 新窗口只复用必要的首次成功前驱，不重复既有首次丢回复矩阵。
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
		} else if cancelled {
			for range 2 {
				progress, err := worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
			}
			worker, request, successorHost, session, resources = verifyInitialCancelledGrow(t, ctx, api, client, coord, store, session, worker, resources, config, source, runner, qmp, request, mode == "cancel-before-vm", transfer, pg, root)
			pg.mu.Lock()
			pg.request = request
			pg.after.Observed = pgResponse(t, request).Observed
			pg.mu.Unlock()
		} else {
			worker = verifyInitialServiceReplies(t, ctx, api, client, store, session, resources, worker, config, source, pg, root)
		}
		if strings.HasPrefix(mode, "active-safety-quiesce-") {
			// 只缩PG、VM保持原最小规格，使用已有512MiB完整资格及真实
			// 首次预算。Prepare/Quiesce仍走生产者，不注入领域Completed。
			request.Kind, request.TargetBuffers, request.TargetVMMemoryBytes = control.Shrink, 256, 512<<20
			pg.mu.Lock()
			pg.request = request
			pg.mu.Unlock()
		}
		// 后继完整Grow使用实际Prepare/Host/Guest/VM/PG/预算/准入，首次永久
		// 头只能在完整Finalize的同CAS被替换；不注入领域Completed。
		s, err := store.Load(ctx)
		require.NoError(t, err)
		if normalPrepareMode {
			verifyProductionNormalPrepareEqualLimit(t, ctx, client, store, session, resources, config, source, pg, root, strings.HasSuffix(mode, "supported"))
			return nil
		}
		if normalEligibilityMode {
			verifyAutomaticNormalEligibility(t, ctx, client, store, session, config, resourceConfig, source, pg, root)
			return nil
		}
		if automaticMode {
			verifyProductionAutomaticBegin(t, ctx, api, client, store, worker, source, pg, root)
		} else {
			_, _, err = store.Begin(ctx, s, session.Actor(), request, 1)
			require.NoError(t, err)
		}
		if retainedInitial {
			verifyProductionServiceRetainedRecovery(t, ctx, mode, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, transfer)
			return nil
		}
		if strings.HasPrefix(mode, "active-safety-prepare-") {
			verifyActiveServiceSafety(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
			return nil
		}
		var progress pgexec.Progress
		if mode == "trusted-prepare-replies" {
			// 建立并打开原初始预算后，沿完整生产链测试下一次Prepare的未知回复。
			worker = runTrustedPrepareReplies(t, ctx, api, client, store, session, resources, worker, config, source, request)
			defer worker.CloseIdleConnections()
		} else {
			progress, err = worker.Advance(ctx)
			require.NoError(t, err)
			require.Equal(t, pgexec.Recorded, progress)
		}
		if strings.HasPrefix(mode, "active-safety-quiesce-") {
			unreceived := strings.Contains(mode, "unreceived")
			pg.faults(unreceived, !unreceived)
			_, err = worker.Advance(ctx)
			require.Error(t, err, "保留原Quiesce在写前已确认、native回复未知的边界")
			require.Equal(t, journal.Unconfirmed, budgetStep(t, store, journal.Quiesce).Phase)
			verifyActiveServiceSafety(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
			return nil
		}
		var prepared budget.Prepared
		require.NoError(t, json.Unmarshal(budgetStep(t, store, journal.PrepareBudget).Observation.Data, &prepared))
		if hostPublicationWaitMode {
			if fixtureHook(t, ctx, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, request) {
				return nil
			}
		}
		if hostServiceClosure {
			// 原Initial及首次开放、Prepare均由正式生产者完成；在本请求
			// 尚未发布Host之前独立验证关闭门禁，不借领域夹具补永久头。
			verifyHostPublisherServiceClosure(t, ctx, client, coord, store, session, worker, prepared, qmp, api, strings.HasSuffix(mode, "seal"))
			return nil
		}
		if successorHost != nil {
			// 取消到后继操作复用同一真实Host owner/Lease/Node账本，
			// 不重复初始化夹具或重建同名Lease来掩盖生命周期。
			_, err = successorHost.Reconcile(ctx)
			require.NoError(t, err)
		} else {
			publishVMHost(t, ctx, client, coord, store, session)
			// 完整结案/自动Grow→Shrink会经过多次正式来源预审，race运行
			// 可能超过静态夹具Lease的60秒寿命。用原UID/holder的真实
			// 选主续租维持Host，不放宽生产过期校验，也不重建同名来源。
			if guestFixtureMode || pgInflightMode || strings.HasPrefix(mode, "completion-audit-") || strings.HasPrefix(mode, "vm-audit-") || retainedService || actualShrinkRecovery || actualRecovery || vmRecovery || pgTakeover || guestTakeover || mode == "auto-finish" || automaticMode || pgSafety || committedExpiry || committedCompletionTransfer || finalizationCancel || strings.HasPrefix(mode, "cleanup-safety-") {
				stopHost := keepPGTakeoverHostOwner(t, ctx, client)
				if strings.Contains(mode, "completed-bound") {
					api.mu.Lock()
					api.p1HostStop = stopHost
					api.mu.Unlock()
				}
			}
		}
		for _, action := range []journal.Action{journal.ReserveHost, journal.ResizeVM} {
			if action == journal.ResizeVM && strings.HasPrefix(mode, "vm-audit-") {
				verifyVMExecAuditCheckpoint(t, ctx, mode, api, store, client, session, worker, pg, root, runner, qmp)
				return nil
			}
			if retainedCapacity && action == journal.ResizeVM {
				// 先由正式完整实际恢复生成v3永久头，保留真正InitialVM；
				// 本轮再验证其后继早期关闭，不手填Header或资源Completed。
				verifyProductionServiceActualRecovery(t, ctx, "actual-safety-recover-vm-planned", api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, transfer)
				verifyProductionRetainedSuccessor(t, ctx, mode, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, transfer)
				return nil
			}
			if actualRecovery && strings.HasSuffix(mode, "vm-planned") && action == journal.ResizeVM {
				// Host已真实持有原峰值，但原ResizeVM尚无派发。保留真正
				// InitialVM来源，不用取消回执或虚构Completed代替首次状态。
				verifyProductionServiceActualRecovery(t, ctx, mode, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, transfer)
				return nil
			}
			progress, err = worker.Advance(ctx)
			require.NoError(t, err, string(action))
			require.Equal(t, pgexec.Recorded, progress)
		}
		if vmRecovery {
			verifyProductionVMServiceRecovery(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root, runner, qmp, transfer)
			return nil
		}
		if actualRecovery && !actualLatePG {
			if strings.Contains(mode, "guest-unreceived") {
				require.NoError(t, runner.Tick(ctx))
				progress, err = worker.Advance(ctx)
				require.NoError(t, err)
				require.Equal(t, pgexec.Recorded, progress)
				// 原Guest写前CAS真实落盘但丢回复，Root尚未收到；不能
				// 用测试手填NoEffect，也不能让恢复补发原Apply。
				api.mu.Lock()
				api.loseJournalReply = true
				api.mu.Unlock()
				_, err = worker.Advance(ctx)
				var lost *journal.UnconfirmedWrite
				require.ErrorAs(t, err, &lost)
			}
			verifyProductionServiceActualRecovery(t, ctx, mode, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, transfer)
			return nil
		}
		if strings.HasPrefix(mode, "active-safety-vm-unknown-") {
			verifyActiveServiceSafety(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
			return nil
		}
		require.NoError(t, runner.Tick(ctx))
		progress, err = worker.Advance(ctx)
		require.NoError(t, err)
		require.Equal(t, pgexec.Recorded, progress)
		for _, action := range []journal.Action{journal.GuestReady, journal.ResizePG, journal.FinalizeBudget, journal.ResumeAdmission} {
			if guestFixtureMode && mode == "guest-service-audit-grow" && action == journal.GuestReady {
				require.Equal(t, journal.Planned, budgetStep(t, store, journal.GuestReady).Phase)
				if fixtureHook(t, ctx, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, request) {
					return nil
				}
			}
			if pgInflightMode && action == journal.ResizePG {
				verifyPGInflightServiceAudit(t, ctx, mode, api, store, client, session, worker, source, pg, root, inflightPeer)
				return nil
			}
			if strings.HasPrefix(mode, "completion-audit-") && (action == journal.ResumeAdmission || action == journal.FinalizeBudget && strings.Contains(mode, "before-finalize")) {
				verifyCompletedServiceAuditLease(t, ctx, mode, api, store, client, session, worker, pg, root)
				return nil
			}
			if action == journal.ResizePG && strings.HasPrefix(mode, "active-safety-guest-complete-") {
				verifyActiveServiceSafety(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
				return nil
			}
			if action == journal.FinalizeBudget && strings.HasPrefix(mode, "finalize-safety-") {
				if strings.HasPrefix(mode, "finalize-safety-recover-") {
					closureMode := "unconfirmed"
					if strings.Contains(mode, "planned") {
						closureMode = "planned"
					}
					verifyPendingFinalizationSafety(t, ctx, "finalize-safety-"+closureMode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
					if finalizationTransfer && !strings.HasSuffix(mode, "complete-takeover") {
						session, resources, worker = transfer.takeoverClosure(t, ctx, session, resources, worker, config, client, source)
						require.NoError(t, runner.Tick(ctx))
					}
					recoveryMode := strings.TrimPrefix(mode, "finalize-safety-recover-")
					if recoveryMode == "planned-takeover" || recoveryMode == "unknown-takeover" || finalizationCancel {
						recoveryMode = "normal"
					}
					worker = verifyProductionCommittedServiceRecovery(t, ctx, "resume-safety-recover-"+recoveryMode, api, store, client, session, resources, config, source, pg, root, transfer, runner)
					if finalizationCancel {
						verifyRecoveredBudgetUnchangedCancel(t, ctx, api, store, client, coord, session, resources, worker, config, source, runner, qmp, pg, root)
					}
					if automaticMode {
						verifyProductionAutomaticSuccessor(t, ctx, client, coord, store, session, resources, worker, config, source, pg, runner, qmp)
					}
					return nil
				}
				verifyPendingFinalizationSafety(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
				return nil
			}
			if action == journal.ResumeAdmission && strings.HasPrefix(mode, "resume-safety-") {
				verifyResumeServiceSafety(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
				if strings.HasPrefix(mode, "resume-safety-recover-") || strings.HasPrefix(mode, "resume-safety-planned-recover-") {
					worker = verifyProductionCommittedServiceRecovery(t, ctx, mode, api, store, client, session, resources, config, source, pg, root, transfer, runner)
					if automaticMode {
						verifyProductionAutomaticSuccessor(t, ctx, client, coord, store, session, resources, worker, config, source, pg, runner, qmp)
					}
				}
				return nil
			}
			if action == journal.ResumeAdmission && strings.HasPrefix(mode, "cleanup-safety-") {
				cleanupMode := strings.TrimPrefix(mode, "cleanup-safety-")
				if strings.HasPrefix(cleanupMode, "recover-") {
					recoveryMode := strings.TrimPrefix(cleanupMode, "recover-")
					closureMode := "applied"
					if recoveryMode == "settled" {
						closureMode, recoveryMode = "settled", "normal"
					}
					verifyCleanupServiceSafety(t, ctx, closureMode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
					worker = verifyProductionCommittedServiceRecovery(t, ctx, "resume-safety-recover-"+recoveryMode, api, store, client, session, resources, config, source, pg, root, transfer, runner)
					if automaticMode {
						verifyProductionAutomaticSuccessor(t, ctx, client, coord, store, session, resources, worker, config, source, pg, runner, qmp)
					}
				} else {
					verifyCleanupServiceSafety(t, ctx, cleanupMode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
				}
				return nil
			}
			s, err = store.Load(ctx)
			require.NoError(t, err)
			if action == journal.FinalizeBudget {
				if cancelled {
					require.NotNil(t, s.State().CapacityHeld)
				} else {
					require.NotNil(t, s.State().InitialHeld)
				}
			}
			if (cancelled || guestTakeover || guestRecovery) && action == journal.GuestReady && !unreceivedGuest && !guestRecoveryUnreceived {
				// 后继操作再覆盖一次真实root setter丢回复；外层WAL和
				// 资源SDK必须保留未知。不能要求本机响应总在1秒内，
				// 也不能把失败改成成功；恢复只能查询同一原命令。
				root.mu.Lock()
				root.loseReply = true
				if guestTakeover {
					// 资源效果已经发生，但Root自身完成落账未确认。后继须先
					// 经正式启动gate Observe原命令，不能靠直接建PG绕过它。
					root.afterApply = func() { root.view.Applied, root.view.Held = false, nil }
				}
				root.mu.Unlock()
			}
			if pgTakeover && action == journal.ResizePG {
				pg.mu.Lock()
				pg.loseResize = true
				pg.mu.Unlock()
			}
			if pgSafety && !actualLatePG && action == journal.ResizePG {
				if strings.Contains(mode, "unreceived") || strings.Contains(mode, "race") {
					api.mu.Lock()
					api.loseJournalReply = true
					api.mu.Unlock()
				} else {
					pg.mu.Lock()
					pg.loseResize = true
					pg.mu.Unlock()
				}
			}
			if (unreceivedGuest || guestRecoveryUnreceived) && action == journal.GuestReady {
				// 完整首次/Prepare/Host/VM均由正式执行器推进；原GuestReady
				// 写前CAS已经持久但回复丢失，Root尚未接收，不能补造NoEffect。
				api.mu.Lock()
				api.loseJournalReply = true
				api.mu.Unlock()
			}
			progress, err = worker.Advance(ctx)
			if actualLatePG && action == journal.ResizePG {
				require.Error(t, err)
				verifyProductionServiceActualRecovery(t, ctx, mode, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, transfer)
				return nil
			}
			if guestRecovery && action == journal.GuestReady {
				require.Error(t, err, "原Guest写前/应用回复必须未知")
				verifyProductionGuestServiceRecovery(t, ctx, mode, api, store, session, resources, worker, resourceConfig, config, client, source, pg, root, qmp, transfer, runner)
				return nil
			}
			if pgSafety && action == journal.ResizePG {
				require.Error(t, err, "原PG派发WAL或实际提交回复未知必须保留")
				verifyPGActiveServiceSafety(t, ctx, mode, api, store, client, session, resources, worker, config, source, pg, root, qmp, transfer)
				if pgRecovery {
					verifyProductionPGResourceRecovery(t, ctx, mode, api, store, session, resources, worker, config, client, source, pg, root, qmp, transfer, runner)
				}
				return nil
			}
			if guestTakeover && action == journal.GuestReady {
				if unreceivedGuest {
					var lost *journal.UnconfirmedWrite
					require.ErrorAs(t, err, &lost)
				} else {
					var lost *resourceguard.ClientError
					require.ErrorAs(t, err, &lost)
					require.True(t, lost.MayHaveExecuted)
				}
				verifyLostGuestTakeoverSettlement(t, ctx, api, client, store, session, resources, worker, config, source, runner, qmp, pg, root, prepared, transfer, unreceivedGuest)
				return nil
			}
			if pgTakeover && action == journal.ResizePG {
				var lost *compute.CallError
				require.ErrorAs(t, err, &lost)
				require.True(t, lost.MayHaveExecuted)
				verifyLostPGTakeoverSettlement(t, ctx, api, client, store, session, resources, worker, config, source, runner, qmp, pg, prepared, transfer)
				return nil
			}
			if cancelled && action == journal.GuestReady {
				var responseErr *resourceguard.ClientError
				require.ErrorAs(t, err, &responseErr)
				require.True(t, responseErr.MayHaveExecuted)
				original := budgetStep(t, store, action)
				require.Equal(t, journal.Unconfirmed, original.Phase)
				restored, restoreErr := session.NewResourceWorker(ctx, resourceConfig)
				require.NoError(t, restoreErr)
				t.Cleanup(restored.CloseIdleConnections)
				worker.CloseIdleConnections()
				worker, restoreErr = session.NewProductionPGWorker(ctx, config, restored, client.CoreV1(), source)
				require.NoError(t, restoreErr)
				t.Cleanup(worker.CloseIdleConnections)
				progress, err = worker.Advance(ctx)
				require.Equal(t, original.CommandSHA256, budgetStep(t, store, action).CommandSHA256)
				root.mu.Lock()
				posts, observes := root.posts, root.observes
				root.mu.Unlock()
				require.Equal(t, 1, posts, "重建后只读原命令，不重发setter")
				require.Equal(t, 1, observes)
			}
			if err != nil && action == journal.GuestReady {
				// 保留严格生产校验；错误时区分夹具实际约束不符与
				// Guest可用容量不足，不通过改断言掩盖来源问题。
				var c resourceguard.Command
				require.NoError(t, json.Unmarshal(budgetStep(t, store, action).Command, &c))
				root.mu.Lock()
				t.Logf("Guest事实：actual=%+v command=%+v validation=%v qualified=%d", root.view.Actual, c, root.view.Actual.ValidateFor(c), prepared.GuestUsableMemoryBytes)
				root.mu.Unlock()
			}
			require.NoError(t, err, string(action))
			require.Equal(t, pgexec.Recorded, progress)
		}
		s, err = store.Load(ctx)
		require.NoError(t, err)
		if retainedFinalized {
			verifyProductionRetainedSuccessor(t, ctx, mode, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, transfer)
			return nil
		}
		require.Nil(t, s.State().InitialHeld)
		require.Nil(t, s.State().CapacityHeld)
		require.NotNil(t, s.State().BudgetHeld)
		if lifecycleMode || cancelled {
			// 取消/Owner 接管现在也通过正式 ReopenService -> CompleteServiceReopen
			// 完成安全恢复。完成后 ServiceLifecycle 是永久恢复证据，顶层协议按
			// service_lifecycle.go 的格式合同升级为 v21；原关闭类别继续保存在
			// ServiceClosure.FormatVersion/冻结上下文中，不能再用旧 v9 顶层版本断言。
			require.EqualValues(t, 21, s.State().ProtocolVersion)
			require.NotNil(t, s.State().ServiceLifecycle)
		} else {
			require.EqualValues(t, 9, s.State().ProtocolVersion)
		}
		posts, _, resizes := pg.counts()
		if lifecycleMode {
			require.Equal(t, lifecyclePosts+1, posts)
		} else if cancelled {
			// 取消/接管恢复现在显式执行一次 ReopenService：原首次开放、恢复开放、
			// 后继正常 Grow 各一次。完成重试仍不得重发，因此精确期望三次。
			require.Equal(t, 3, posts, "显式取消恢复只新增一次恢复开放，后继正常扩容只再开放一次")
		} else if actualShrinkRecovery || mode == "auto-finish" || automaticMode {
			require.Equal(t, 2, posts)
		} else {
			require.Equal(t, 3, posts, "首次setter发送前/后各丢一次，正常后继只再开放一次")
		}
		require.Equal(t, 1, resizes)
		qmp.mu.Lock()
		require.Equal(t, 1, qmp.writes)
		qmp.mu.Unlock()
		if guestFixtureMode && mode == "guest-service-audit-shrink" {
			if fixtureHook(t, ctx, api, store, client, coord, session, resources, worker, config, source, pg, root, runner, qmp, request) {
				return nil
			}
		}
		if actualShrinkRecovery {
			verifyProductionShrinkActualRecovery(t, ctx, api, client, coord, store, session, resources, worker, source, pg, root, runner, qmp)
			return nil
		}
		if mode == "auto-finish" {
			worker = verifyAutomaticNormalFinish(t, ctx, api, client, store, session, resources, worker, config, source, pg, root)
		}
		if automaticMode {
			t.Log("自动Grow全部领域确认，开始生产结案与自动Shrink")
			verifyProductionAutomaticSuccessor(t, ctx, client, coord, store, session, resources, worker, config, source, pg, runner, qmp)
			return nil
		}
		finishTrustedPrepareHost(t, ctx, api, client, store, session, worker, prepared, mode == "cancel-before-vm")
		return nil
	})
	require.NoError(t, err)
}

// 同一选主和账本贯穿两个自动期限与后续显式恢复。只验证 Owner 和协议
// peer 的门禁及归档，不连接 SQL，也不推断线上管理端是否启用。
func TestProductionIdleExpiredExplicitRecovery(t *testing.T) {
	verified := false
	productionInitialServiceWithFixtureHook(t, "enforced-budget-recovery-cache-idle-root",
		func(t *testing.T, ctx context.Context, api *ownerAPI, store *journal.Store, _ *kubefake.Clientset,
			_ coordclient.CoordinationV1Interface, session *Session, _ *ResourceWorker, worker *PGWorker,
			_ compute.Config, _ budget.QualificationSource, pg *initialServicePG, root *guestRootFixture,
			_ *vmguard.Runner, qmp *vmQMPPeer, _ control.Request) bool {
			require.False(t, verified)
			verifyIdleExpiredExplicitRecovery(t, ctx, api, store, session, worker, pg, root, qmp)
			verified = true
			return true
		})
	require.True(t, verified, "必须实际到达原关闭后的显式恢复")
}

func verifyIdleExpiredExplicitRecovery(t *testing.T, ctx context.Context, api *ownerAPI, store *journal.Store,
	session *Session, worker *PGWorker, pg *initialServicePG, root *guestRootFixture, qmp *vmQMPPeer) {
	t.Helper()
	attachIdleCachePolicy(t, worker)
	require.Equal(t, control.AdmissionPolicyEnforcedBudget, worker.client.AdmissionPolicy())
	instance, epoch := worker.Binding()
	load := func() *journal.Snapshot {
		t.Helper()
		require.NoError(t, session.Check(ctx))
		s, err := store.Load(ctx)
		require.NoError(t, err)
		require.True(t, s.Dispatchable())
		m := s.State()
		require.Equal(t, session.Actor(), m.Owner)
		require.Equal(t, &instance, m.PGInstance)
		require.Nil(t, m.Active)
		return s
	}
	waitUntil := func(at time.Time) {
		t.Helper()
		select {
		case <-time.After(time.Until(at)):
			require.False(t, time.Now().Before(at))
		case <-ctx.Done():
			t.Fatal("原选主夹具提前结束")
		}
	}
	initial := load().State()
	require.Nil(t, initial.ServiceClosure)
	require.NotNil(t, initial.InitialHeld)
	before := pg.shared().Observed
	require.True(t, before.AdmissionOpen)
	posts, queries, resizes := pg.counts()
	qmp.mu.Lock()
	vmWrites := qmp.writes
	qmp.mu.Unlock()

	// 前七次 502 耗尽开放时的读取，第八次使首轮关闭审计只读延后。
	root.mu.Lock()
	states, processes := root.idleStateReads, root.idleProcessReads
	writes, fences, cancels := root.posts, root.rootFencePosts, root.cancellations
	root.idleReadPath = "/dsg/v1/resource/state"
	root.idleReadStatus, root.idleReadFailures = http.StatusBadGateway, 8
	root.mu.Unlock()
	progress, err := worker.Advance(ctx)
	require.NoError(t, err)
	require.Equal(t, pgexec.Recorded, progress)
	closed := load()
	m := closed.State()
	require.NotNil(t, worker.idleRootRecovery)
	r := *worker.idleRootRecovery
	require.True(t, r.matches(m))
	c := m.ServiceClosure
	require.Equal(t, initial.Sequence+1, c.StartedSequence)
	require.Equal(t, c.StartedSequence+1, c.RecordedSequence)
	require.Equal(t, c.RecordedSequence, m.Sequence)
	require.False(t, c.Query)
	require.Equal(t, before.AdmissionRevision+1, c.Request.Revision)
	require.Equal(t, control.AdmissionApplied, c.Receipt.Disposition)
	_, _, _, selector := c.Selection()
	require.Equal(t, r.selector, selector)
	closedPG := pg.shared().Observed
	require.False(t, closedPG.AdmissionOpen)
	require.Equal(t, c.Request.Revision, closedPG.AdmissionRevision)
	pg.mu.Lock()
	pg.reopenFixture = &serviceReopenPG{mode: "normal", api: api, root: root}
	pg.mu.Unlock()
	checkEffects := func(stateReads, processReads, opens int) {
		t.Helper()
		root.mu.Lock()
		reads := [2]int{root.idleStateReads - states, root.idleProcessReads - processes}
		changes := [3]int{root.posts, root.rootFencePosts, root.cancellations}
		root.mu.Unlock()
		require.Equal(t, [2]int{stateReads, processReads}, reads)
		require.Equal(t, [3]int{writes, fences, cancels}, changes)
		qmp.mu.Lock()
		current := qmp.writes
		qmp.mu.Unlock()
		require.Equal(t, vmWrites, current)
		p, q, z := pg.counts()
		require.Equal(t, [3]int{posts + 1, queries, resizes}, [3]int{p, q, z})
		pg.mu.Lock()
		defer pg.mu.Unlock()
		reopen := pg.reopenFixture
		require.Equal(t, opens, reopen.posts)
		require.Zero(t, reopen.closes)
		require.Zero(t, reopen.queries)
		require.Zero(t, reopen.renewals)
		require.Zero(t, pg.leaseRenewals)
	}
	checkClosed := func() {
		t.Helper()
		s := load()
		require.Equal(t, closed.ResourceVersion(), s.ResourceVersion())
		require.Equal(t, m, s.State())
		require.Equal(t, closedPG, pg.shared().Observed)
		checkEffects(8, 0, 0)
	}
	checkEffects(7, 0, 0)
	require.Equal(t, r.selectedAt.Add(10*time.Second), r.nextRead)
	require.Equal(t, r.selectedAt.Add(30*time.Second), r.deadline)
	require.Equal(t, r.selectedAt.Add(120*time.Second), r.completionDeadline)
	waitUntil(r.nextRead)
	progress, err = worker.Advance(ctx)
	require.ErrorIs(t, err, ErrServiceSafety)
	require.Equal(t, pgexec.AwaitingFact, progress)
	require.NotNil(t, worker.idleRootRecovery)
	require.Equal(t, r.deadline, worker.idleRootRecovery.deadline)
	require.Equal(t, r.completionDeadline, worker.idleRootRecovery.completionDeadline)
	require.False(t, worker.idleRootRecovery.nextRead.Before(r.nextRead.Add(10*time.Second)))
	require.True(t, worker.idleRootRecovery.nextRead.Before(r.deadline))
	checkClosed()

	// 来源现在已经正常。刻意错过第二次复查，在两个原期限后各推进一次，
	// 不能由周期轮询补发，也不能改写原关闭或获得新的自动选择。
	for i, at := range []time.Time{r.deadline, r.completionDeadline} {
		waitUntil(at)
		progress, err = worker.Advance(ctx)
		require.ErrorIs(t, err, ErrServiceSafety)
		require.Equal(t, pgexec.AwaitingFact, progress)
		require.Nil(t, worker.idleRootRecovery)
		if i == 0 {
			require.True(t, time.Now().Before(r.completionDeadline))
		}
		checkClosed()
	}

	// 与正式协调入口相同的串行分派。反例均须先通过协议校验，避免仅测
	// 到语法错误。每个拒绝都重新读取 WAL、PG、Root 与 VM 的副作用计数。
	command := closureControl(session, instance, control.CoordinationRecoverServiceLifecycle, selector)
	wrongOwner, wrongBoot, wrongSelector := command, command, command
	// 原夹具的 boot 已是 uint64 上限，取另一个非零值，避免自增回绕。
	other := func(current control.Uint64) control.Uint64 {
		if current == 1 {
			return 2
		}
		return 1
	}
	wrongOwner.ExpectedOwnerEpoch = other(epoch)
	wrongBoot.Instance.PGBootID = other(instance.PGBootID)
	wrongSelector.Selector = strings.Repeat("ab", 32)
	require.NotEqual(t, selector, wrongSelector.Selector)
	for _, bad := range []control.CoordinationCommand{wrongOwner, wrongBoot, wrongSelector} {
		require.NoError(t, bad.Validate())
		result, err := worker.executeControl(ctx, bad)
		if bad.Selector == selector {
			require.ErrorIs(t, err, ErrControlUnavailable)
		} else {
			require.ErrorContains(t, err, "latest complete closure selector")
		}
		require.Equal(t, pgexec.AwaitingFact, result.Progress)
		require.Nil(t, worker.idleRootRecovery)
		checkClosed()
	}
	result, err := worker.executeControl(ctx, command)
	require.NoError(t, err)
	require.Equal(t, pgexec.Recorded, result.Progress)
	require.Equal(t, epoch, result.OwnerEpoch)
	require.Equal(t, command.Instance, result.Instance)
	require.Nil(t, worker.idleRootRecovery)
	final := load().State()
	require.Equal(t, &final, result.State)
	require.Nil(t, final.ServiceClosure)
	require.Equal(t, initial.InitialHeld, final.InitialHeld)
	require.Equal(t, initial.HighWater, final.HighWater)
	require.Equal(t, initial.History, final.History)
	life := final.ServiceLifecycle
	require.NotNil(t, life)
	require.Equal(t, m.Owner, life.Origin)
	require.Equal(t, "serving", life.SafetyStage)
	require.True(t, life.Current.BudgetBound())
	var frozen struct {
		Closed *journal.ServiceClosure `json:"service_closure"`
	}
	require.NoError(t, json.Unmarshal(life.Context, &frozen))
	require.NotNil(t, frozen.Closed)
	open := frozen.Closed.Reopen
	require.NotNil(t, open)
	// 生命周期把原关闭版本移到开放记录，嵌套的关闭正文不再带版本号。
	require.Equal(t, m.ClosureFormatVersion(), open.ClosureVersion)
	original := *c
	original.FormatVersion = 0
	frozen.Closed.Reopen = nil
	require.Equal(t, &original, frozen.Closed)
	require.Equal(t, m.Owner, open.Origin)
	require.Equal(t, journal.Settled, open.Phase)
	require.Nil(t, open.Closing)
	require.Zero(t, open.Attempt)
	require.False(t, open.Query)
	require.True(t, open.Request.Open)
	require.Equal(t, instance, open.Request.Instance)
	require.Equal(t, c.Request.Revision+1, open.Request.Revision)
	require.Equal(t, c.Request.BudgetCommitmentID, open.Request.BudgetCommitmentID)
	require.NotNil(t, open.Receipt)
	require.True(t, open.Receipt.Confirms())
	require.True(t, open.Receipt.Observed.AdmissionOpen)
	require.Equal(t, open.Request, open.Receipt.Request)
	require.Equal(t, m.Sequence+1, open.StartedSequence)
	require.Equal(t, open.StartedSequence+1, open.RecordedSequence)
	require.Equal(t, open.RecordedSequence+1, life.RecordedSequence)
	require.Equal(t, final.Sequence, life.RecordedSequence)
	now := pg.shared().Observed
	require.True(t, now.AdmissionOpen)
	require.Equal(t, now, life.Current.Snapshot())
	require.Equal(t, instance, now.Instance)
	require.Equal(t, before.CapacityGeneration, now.CapacityGeneration)
	require.Equal(t, before.IssuerFloorEpoch, now.IssuerFloorEpoch)
	require.Equal(t, open.Request.Revision, now.AdmissionRevision)
	checkEffects(12, 4, 1)
	t.Logf("自动首窗和总窗过期，零补发；显式恢复经四次来源核验，原关闭、唯一开放、归档序号 %d/%d/%d",
		c.RecordedSequence, open.RecordedSequence, life.RecordedSequence)
}

// 同一首次启动串联预算保存/Start/原setter前后/Record丢回复及SDK重建；
// 无开放WAL时Root漂移仍只拒绝新开放；已有开放未知后资格丢失会安全
// 关闭，单独由initial_service_safety_test验证，不再在本正常成功链中
// 依赖“资格恢复就可继续旧开放”。本链只验证健康来源下的丢回复恢复。
func verifyInitialServiceReplies(t *testing.T, ctx context.Context, api *ownerAPI, client *kubefake.Clientset, store *journal.Store, session *Session, resources *ResourceWorker, worker *PGWorker, config compute.Config, source budget.QualificationSource, pg *initialServicePG, root *guestRootFixture) *PGWorker {
	t.Helper()
	rebuild := func() *PGWorker {
		worker.CloseIdleConnections()
		next, err := session.NewProductionPGWorker(ctx, config, resources, client.CoreV1(), source)
		require.NoError(t, err)
		t.Cleanup(next.CloseIdleConnections)
		return next
	}
	api.mu.Lock()
	api.loseJournalReply = true
	api.mu.Unlock()
	_, err := worker.Advance(ctx)
	var unknown *journal.UnconfirmedWrite
	require.ErrorAs(t, err, &unknown)
	s, err := store.Load(ctx)
	require.NoError(t, err)
	require.NotNil(t, s.State().InitialHeld)
	require.Nil(t, s.State().InitialHeld.Admission)
	posts, _, _ := pg.counts()
	require.Zero(t, posts)
	worker = rebuild()
	root.mu.Lock()
	root.view.Actual.MemoryMaxBytes++
	root.mu.Unlock()
	_, err = worker.Advance(ctx)
	require.Error(t, err)
	root.mu.Lock()
	root.view.Actual.MemoryMaxBytes--
	root.mu.Unlock()
	posts, _, _ = pg.counts()
	require.Zero(t, posts)
	api.mu.Lock()
	api.loseJournalReply = true
	api.mu.Unlock()
	_, err = worker.Advance(ctx)
	require.ErrorAs(t, err, &unknown)
	s, err = store.Load(ctx)
	require.NoError(t, err)
	require.NotNil(t, s.State().InitialHeld.Admission)
	selector := s.State().InitialHeld.Admission.CommandSHA256
	worker = rebuild()
	_, err = worker.Advance(ctx)
	require.ErrorIs(t, err, resourceguard.ErrUnknown, "健康来源NotFound只保留未知，不自动重发")
	posts, queries, _ := pg.counts()
	require.Zero(t, posts)
	require.Positive(t, queries)
	_, err = worker.ReplayInitialAdmission(ctx, strings.Repeat("0", 64))
	require.Error(t, err)
	pg.faults(true, false)
	// 原重放经过实际PG循环的独立可信通道；普通第一次Tick仍只查原未知。
	// 首次setter前丢回复后终止本次循环，取消子ctx不取消Session或清pending。
	loopCtx, stopLoop := context.WithCancel(ctx)
	selections := make(chan string, 1)
	selections <- selector
	err = worker.Run(loopCtx, PGLoopOptions{PollInterval: 20 * time.Millisecond, Wake: nil, Replay: nil, AdmissionReplay: nil, ResourceReplay: nil, PrepareReplay: nil, InitialAdmissionReplay: selections, VMReplay: nil, AbortReplay: nil, UnchangedAdmissionRecovery: nil, CapacityAdmissionRecovery: nil, Observe: func(Tick) {
		posts, _, _ := pg.counts()
		if posts == 1 {
			stopLoop()
		}
	}})
	stopLoop()
	require.ErrorIs(t, err, context.Canceled)
	_, err = worker.Advance(ctx)
	require.ErrorIs(t, err, resourceguard.ErrUnknown)
	pg.faults(false, true)
	_, err = worker.ReplayInitialAdmission(ctx, selector)
	require.Error(t, err)
	posts, _, _ = pg.counts()
	require.Equal(t, 2, posts)
	s, err = store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, journal.Unconfirmed, s.State().InitialHeld.Admission.Phase)
	api.mu.Lock()
	api.loseJournalReply = true
	api.mu.Unlock()
	_, err = worker.Advance(ctx)
	require.ErrorAs(t, err, &unknown)
	worker = rebuild()
	s, err = store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, journal.Settled, s.State().InitialHeld.Admission.Phase)
	require.Nil(t, s.State().Active)
	require.Nil(t, s.State().HighWater)
	pending, _ := worker.client.PendingAdmission()
	require.Nil(t, pending)
	// 已开放后的资格失效由独立service_safety组合验证，其正确结果是
	// 保留关闭；不能把故障混进本正常链再靠恢复资格自动重新开放。
	progress, err := worker.Advance(ctx)
	require.NoError(t, err)
	require.Equal(t, pgexec.Idle, progress)
	return worker
}
