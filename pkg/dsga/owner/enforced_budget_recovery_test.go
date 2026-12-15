package owner

import (
	"context"
	"encoding/json"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/compute"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/policy"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"github.com/stretchr/testify/require"
	kubefake "k8s.io/client-go/kubernetes/fake"
)

func TestProductionEnforcedBudgetFormalRecovery(t *testing.T) {
	for _, mode := range []string{"restored", "takeover", "source-drift", "wrong-selector", "open-takeover", "open-takeover-source-drift"} {
		t.Run(mode, func(t *testing.T) {
			productionInitialService(t, "enforced-budget-recovery-"+mode)
		})
	}
}

// 使用同一正式恢复前驱；PG gate 是协议 peer，真实 K8s 后继伸缩另行验收。
func TestProductionEnforcedBudgetRecoveryHistoryAllowsNewGate(t *testing.T) {
	productionInitialService(t, "enforced-budget-recovery-new-gate")
}

func TestProductionSameOwnerIdleRootAutoRecovery(t *testing.T) {
	productionInitialService(t, "enforced-budget-recovery-automatic-idle-root")
}

func TestProductionCacheOwnerIdleRootAutoRecovery(t *testing.T) {
	productionInitialService(t, "enforced-budget-recovery-cache-idle-root")
}

func attachIdleCachePolicy(t *testing.T, worker *PGWorker) {
	t.Helper()
	config := runtimeselection.CachePolicySelection{TenantID: strings.Repeat("a", 32), TimelineID: strings.Repeat("b", 32), RequestDeadlineSeconds: 120,
		Policy: policy.CacheConfig{
			Targets:               []policy.CacheTarget{{ID: "cold", SharedBuffers: 128}, {ID: "warm", SharedBuffers: 512, LFCLimitBytes: 32 << 20}},
			Edges:                 []policy.CacheEdge{{From: "cold", To: "warm"}, {From: "warm", To: "cold"}},
			SampleIntervalSeconds: 10, MaximumSampleGapSeconds: 30, GrowWindowSeconds: 30, ShrinkWindowSeconds: 180, CooldownSeconds: 60, UseLimitPermille: 800, NormalGuardPermille: 900,
		}}
	require.NoError(t, config.Validate())
	engine, err := policy.NewCache(config.Policy)
	require.NoError(t, err)
	worker.cacheAutomatic = &automaticCache{config: config, engine: engine}
	worker.cacheAllocationSource = &budget.QualificationSource{Claim: budget.ObjectRef{Name: "allocation-source", UID: "allocation-uid"}, SHA256: strings.Repeat("b", 64)}
}

func TestIdleCacheRecoveryRequiresOriginalPolicy(t *testing.T) {
	w := &PGWorker{qualification: &budget.QualificationSource{Claim: budget.ObjectRef{Name: "base", UID: "base-uid"}, SHA256: strings.Repeat("a", 64)}}
	_, ok := w.currentIdleRecoveryPolicy()
	require.False(t, ok)
	attachIdleCachePolicy(t, w)
	orig, ok := w.currentIdleRecoveryPolicy()
	require.True(t, ok)
	require.Equal(t, 10*time.Second, orig.interval)
	require.Equal(t, 30*time.Second, orig.gap)
	for name, mutate := range map[string]func(*PGWorker){
		"pending":     func(w *PGWorker) { w.cacheAutomatic.pending = &cachePolicyProposal{} },
		"suspend":     func(w *PGWorker) { w.suspensionOperation = "suspend" },
		"missing":     func(w *PGWorker) { w.cacheAllocationSource = nil },
		"same claim":  func(w *PGWorker) { w.cacheAllocationSource = w.qualification },
		"ambiguous":   func(w *PGWorker) { w.automatic = &automaticMemory{} },
		"replaced":    func(w *PGWorker) { attachIdleCachePolicy(t, w) },
		"not applied": func(w *PGWorker) { w.runtimeStatus = &runtimeselection.Status{State: "waiting_for_original_selection"} },
		"changed": func(w *PGWorker) {
			w.runtimeStatus = &runtimeselection.Status{State: "applied", DesiredGeneration: 2, AppliedGeneration: 1}
		},
	} {
		t.Run(name, func(t *testing.T) {
			child := &PGWorker{cacheAutomatic: w.cacheAutomatic, cacheAllocationSource: w.cacheAllocationSource, qualification: w.qualification}
			child.cacheAutomatic.pending = nil
			mutate(child)
			now, valid := child.currentIdleRecoveryPolicy()
			require.False(t, valid && now == orig)
		})
	}
}

func verifyAutomaticIdleRootRecovery(t *testing.T, cacheOnly bool, ctx context.Context, api *ownerAPI, store *journal.Store,
	worker *PGWorker, core *kubefake.Clientset, pg *initialServicePG, root *guestRootFixture) {
	t.Helper()
	httpStatus := http.StatusServiceUnavailable
	if cacheOnly {
		attachIdleCachePolicy(t, worker)
		prepareIdleUnknown(t, worker)
		require.Nil(t, worker.automatic)
		httpStatus = http.StatusBadGateway
	} else {
		policyInput := automaticConfig(policy.Target{VMMemoryBytes: pg.request.TargetVMMemoryBytes, Buffers: pg.shared().Observed.HighBuffers})
		policyInput.MinimumVMMemoryBytes = pg.request.TargetVMMemoryBytes
		policyInput.MaximumVMMemoryBytes = pg.request.TargetVMMemoryBytes
		policyInput.MaximumSampleGapSeconds = 90
		require.NoError(t, worker.ConfigureAutomaticMemory(policyInput, core.CoreV1()))
	}
	before, err := store.Load(ctx)
	require.NoError(t, err)
	require.Nil(t, before.State().ServiceClosure)
	originalObserved := pg.shared().Observed
	_, _, originalResizes := pg.counts()
	root.mu.Lock()
	rootPosts := root.posts
	root.idleReadPath = "/dsg/v1/resource/state"
	root.idleReadStatus = httpStatus
	root.idleReadFailures = 20
	root.mu.Unlock()

	clockCase := t.Name() == "TestAdvanceIdleClosureClock"
	if clockCase {
		api.mu.Lock()
		api.observedVMPatchAt = time.Time{}
		api.observeNextVMPatch = true
		api.mu.Unlock()
	}
	beforeAdvance := time.Now()
	progress, err := worker.Advance(ctx)
	diagnostic := worker.diagnosticTick(progress, err)
	require.NoError(t, err)
	require.Equal(t, pgexec.Recorded, progress)
	require.NotNil(t, diagnostic.IdleService)
	require.Equal(t, "root_state_read", diagnostic.IdleService.Stage())
	require.Equal(t, "resource_response_unconfirmed", diagnostic.IdleService.Type())
	require.Equal(t, httpStatus, diagnostic.IdleService.HTTPStatus())
	require.Equal(t, "http_status", diagnostic.IdleService.ResponsePart())
	closed, err := store.Load(ctx)
	require.NoError(t, err)
	require.NotNil(t, closed.State().ServiceClosure)
	require.Equal(t, "idle_source_unconfirmed", closed.State().ServiceClosure.Reason)
	require.False(t, pg.shared().Observed.AdmissionOpen)
	require.NotNil(t, worker.idleRootRecovery)
	require.True(t, worker.idleRootRecovery.matches(closed.State()))
	if clockCase {
		api.mu.Lock()
		committedAt := api.observedVMPatchAt
		api.mu.Unlock()
		require.False(t, committedAt.IsZero())
		r := worker.idleRootRecovery
		start := r.nextRead.Add(-r.policy.interval)
		require.False(t, start.Before(beforeAdvance))
		require.False(t, start.After(committedAt), "clock must include CAS response latency")
		require.True(t, r.deadline.Equal(start.Add(min(r.policy.gap, r.policy.request))))
		require.True(t, r.completionDeadline.Equal(start.Add(r.policy.request)))
		for _, duration := range []time.Duration{r.policy.interval, r.policy.gap, r.policy.request} {
			end, ok := idleRootRecoveryReadDeadline(start, start.Add(duration), r.policy)
			require.Equal(t, r.deadline, end)
			require.Equal(t, duration < min(r.policy.gap, r.policy.request), ok)
		}
		_, exact := idleRootRecoveryReadDeadline(start, r.deadline, r.policy)
		require.False(t, exact)
		_, justBefore := idleRootRecoveryReadDeadline(start, r.deadline.Add(-time.Nanosecond), r.policy)
		require.True(t, justBefore)
		t.Log("closure clock bounded by first VM mutation")
	}

	pg.mu.Lock()
	pg.reopenFixture = &serviceReopenPG{mode: "normal", api: api, root: root}
	pg.mu.Unlock()
	root.mu.Lock()
	root.idleReadStatus, root.idleReadFailures = 0, 0
	if cacheOnly {
		root.idleReadStatus, root.idleReadFailures = http.StatusBadGateway, 1
		if t.Name() == "TestJointIdleProcessRetry" {
			root.idleReadPath = "/dsg/v1/resource/process"
		}
	}
	stateReads, processReads := root.idleStateReads, root.idleProcessReads
	fences, cancellations := root.rootFencePosts, root.cancellations
	root.mu.Unlock()
	if cacheOnly {
		// The first formal source audit still sees a 502. It may only
		// schedule another read under the original choice and both deadlines.
		selected := worker.idleRootRecovery
		original := *selected
		require.Equal(t, 20*time.Second, original.deadline.Sub(original.nextRead))
		require.Equal(t, 90*time.Second, original.completionDeadline.Sub(original.deadline))
		closedPG := pg.shared().Observed
		closedPosts, _, closedResizes := pg.counts()
		selected.nextRead = time.Now().Add(-time.Nanosecond)
		started := time.Now()
		progress, err = worker.Advance(ctx)
		require.ErrorIs(t, err, ErrServiceSafety)
		require.Equal(t, pgexec.AwaitingFact, progress)
		require.Same(t, selected, worker.idleRootRecovery)
		require.Equal(t, original.selector, selected.selector)
		require.Equal(t, original.owner, selected.owner)
		require.Equal(t, original.instance, selected.instance)
		require.True(t, original.policy == selected.policy)
		require.Equal(t, original.deadline, selected.deadline)
		require.Equal(t, original.completionDeadline, selected.completionDeadline)
		require.False(t, selected.nextRead.Before(started.Add(10*time.Second)))
		waiting, loadErr := store.Load(ctx)
		require.NoError(t, loadErr)
		require.Equal(t, closed.ResourceVersion(), waiting.ResourceVersion())
		require.Equal(t, closed.State(), waiting.State())
		require.Equal(t, closedPG, pg.shared().Observed)
		posts, _, resizes := pg.counts()
		require.Equal(t, closedPosts, posts)
		require.Equal(t, closedResizes, resizes)
		pg.mu.Lock()
		openWrites, closeWrites, renewWrites := pg.reopenFixture.posts, pg.reopenFixture.closes, pg.leaseRenewals
		pg.mu.Unlock()
		require.Zero(t, openWrites)
		require.Zero(t, closeWrites)
		require.Zero(t, renewWrites)
		root.mu.Lock()
		failedReads, failedProcesses := root.idleStateReads, root.idleProcessReads
		writes, changedFloor, cancelled := root.posts, root.rootFencePosts, root.cancellations
		root.mu.Unlock()
		require.Equal(t, stateReads+1, failedReads)
		if t.Name() == "TestJointIdleProcessRetry" {
			require.Equal(t, processReads+1, failedProcesses)
			processReads = failedProcesses
		} else {
			require.Equal(t, processReads, failedProcesses)
		}
		require.Equal(t, rootPosts, writes)
		require.Equal(t, fences, changedFloor)
		require.Equal(t, cancellations, cancelled)
		stateReads = failedReads
		if exerciseIdleUnknown(t, ctx, api, store, worker, pg, root, closed) {
			return
		}
		if t.Name() == "TestAdvanceIdleExpired" || t.Name() == "TestAdvanceIdleSuspend" {
			selected.nextRead = time.Now().Add(-time.Second)
			if t.Name() == "TestAdvanceIdleExpired" {
				selected.deadline = time.Now().Add(-time.Nanosecond)
				require.True(t, time.Now().Before(selected.completionDeadline))
			} else {
				worker.suspensionOperation = "op_suspend"
			}
			outcome, advanceErr := worker.Advance(ctx)
			require.ErrorIs(t, advanceErr, ErrServiceSafety)
			if t.Name() == "TestAdvanceIdleExpired" {
				require.Equal(t, pgexec.AwaitingFact, outcome)
			} else {
				if outcome == pgexec.Reconciled {
					require.NotNil(t, worker.suspensionDrain)
				} else {
					require.Equal(t, pgexec.AwaitingFact, outcome)
					var suspensionErr *SuspensionSourceError
					require.ErrorAs(t, advanceErr, &suspensionErr)
					require.Contains(t, []string{"native_drain", "drain_validation"}, suspensionErr.Stage)
				}
				t.Log("Advance authenticated suspension reached drain")
			}
			require.Nil(t, worker.idleRootRecovery)
			latest, readErr := store.Load(ctx)
			require.NoError(t, readErr)
			require.Equal(t, closed.ResourceVersion(), latest.ResourceVersion())
			require.Equal(t, closed.State(), latest.State())
			require.Equal(t, closedPG, pg.shared().Observed)
			pg.mu.Lock()
			no, nc, nr := pg.reopenFixture.posts, pg.reopenFixture.closes, pg.leaseRenewals
			pg.mu.Unlock()
			require.Zero(t, no)
			require.Zero(t, nc)
			require.Zero(t, nr)
			root.mu.Lock()
			ns, np := root.idleStateReads, root.idleProcessReads
			wp, wf, wc := root.posts, root.rootFencePosts, root.cancellations
			root.mu.Unlock()
			require.Equal(t, failedReads, ns)
			require.Equal(t, failedProcesses, np)
			require.Equal(t, rootPosts, wp)
			require.Equal(t, fences, wf)
			require.Equal(t, cancellations, wc)
			t.Log("Advance retained original closed state without reopen")
			return
		}
		// 只推进原自动选择，避免普通轮询在断言前消费待核事实。
		if t.Name() == "TestJointIdleDeadline" || t.Name() == "TestJointIdleSuspension" {
			selected.nextRead = time.Now().Add(-time.Second)
			if t.Name() == "TestJointIdleDeadline" {
				selected.deadline = time.Now().Add(-time.Nanosecond)
				require.True(t, time.Now().Before(selected.completionDeadline))
			} else {
				worker.suspensionOperation = "op_suspend"
			}
			handled, outcome, advanceErr := worker.advanceIdleRootRecovery(ctx)
			require.NoError(t, advanceErr)
			require.False(t, handled)
			require.Equal(t, pgexec.AwaitingFact, outcome)
			require.Nil(t, worker.idleRootRecovery)
			latest, readErr := store.Load(ctx)
			require.NoError(t, readErr)
			require.Equal(t, closed.ResourceVersion(), latest.ResourceVersion())
			require.Equal(t, closed.State(), latest.State())
			require.Equal(t, closedPG, pg.shared().Observed)
			root.mu.Lock()
			ns, np, nw, nf := root.idleStateReads, root.idleProcessReads, root.posts, root.rootFencePosts
			root.mu.Unlock()
			require.Equal(t, failedReads, ns)
			require.Equal(t, failedProcesses, np)
			require.Equal(t, rootPosts, nw)
			require.Equal(t, fences, nf)
			pg.mu.Lock()
			no, nc, nr := pg.reopenFixture.posts, pg.reopenFixture.closes, pg.leaseRenewals
			pg.mu.Unlock()
			require.Zero(t, no)
			require.Zero(t, nc)
			require.Zero(t, nr)
			t.Log("joint guard stopped before reads and writes")
			return
		}
	}
	worker.idleRootRecovery.nextRead = time.Now().Add(-time.Nanosecond)
	progress, err = worker.Advance(ctx)
	require.NoError(t, err)
	require.Equal(t, pgexec.Recorded, progress)
	require.Nil(t, worker.idleRootRecovery)
	after, err := store.Load(ctx)
	require.NoError(t, err)
	require.Nil(t, after.State().ServiceClosure)
	require.NotNil(t, after.State().ServiceLifecycle)
	require.Equal(t, "serving", after.State().ServiceLifecycle.SafetyStage)
	require.Equal(t, before.State().Owner, after.State().Owner)
	require.Equal(t, before.State().PGInstance, after.State().PGInstance)
	require.Equal(t, before.State().InitialHeld, after.State().InitialHeld)
	require.Equal(t, before.State().History, after.State().History)
	require.Nil(t, after.State().Active)
	observed := pg.shared().Observed
	require.True(t, observed.AdmissionOpen)
	require.Equal(t, originalObserved.Instance, observed.Instance)
	require.Equal(t, originalObserved.CapacityGeneration, observed.CapacityGeneration)
	require.Equal(t, originalObserved.IssuerFloorEpoch, observed.IssuerFloorEpoch)
	_, _, laterResizes := pg.counts()
	require.Equal(t, originalResizes, laterResizes)
	pg.mu.Lock()
	opens, renewals := pg.reopenFixture.posts, pg.leaseRenewals
	pg.mu.Unlock()
	require.Equal(t, 1, opens)
	require.Zero(t, renewals)
	root.mu.Lock()
	laterRootPosts := root.posts
	laterStateReads, laterProcessReads := root.idleStateReads, root.idleProcessReads
	root.mu.Unlock()
	require.Equal(t, rootPosts, laterRootPosts)
	if cacheOnly {
		// Before intent CAS, before setter, after setter, before completion CAS.
		require.Equal(t, 4, laterStateReads-stateReads)
		require.Equal(t, 4, laterProcessReads-processReads)
	}
	t.Logf("Root %d exhausted the original read window; one native reopen restored the same permanent budget, Owner and PG boot", httpStatus)
}

func verifyEnforcedBudgetRecovery(t *testing.T, ctx context.Context, mode string, f *businessOwnerTransfer,
	session *Session, resources *ResourceWorker, worker *PGWorker, config compute.Config, core *kubefake.Clientset,
	source budget.QualificationSource, pg *initialServicePG, root *guestRootFixture, runner *vmguard.Runner) {
	t.Helper()
	require.True(t, pg.shared().Observed.AdmissionOpen)
	if mode == "automatic-idle-root" || mode == "cache-idle-root" {
		verifyAutomaticIdleRootRecovery(t, mode == "cache-idle-root", ctx, f.api, f.store, worker, core, pg, root)
		return
	}
	if mode == "open-takeover" || mode == "open-takeover-source-drift" {
		verifyOpenBudgetTakeover(t, ctx, mode == "open-takeover-source-drift", f, session, config, core, source, pg, root, runner)
		return
	}
	// 在原运行入口观察到实际 Guest 硬限漂移，先完成保护关闭。
	root.mu.Lock()
	root.view.Actual.MemoryMaxBytes++
	root.mu.Unlock()
	progress, err := worker.Advance(ctx)
	require.NoError(t, err)
	require.Equal(t, pgexec.Recorded, progress)
	closed, err := f.store.Load(ctx)
	require.NoError(t, err)
	require.NotNil(t, closed.State().ServiceClosure)
	require.False(t, pg.shared().Observed.AdmissionOpen)
	if mode != "source-drift" {
		root.mu.Lock()
		root.view.Actual.MemoryMaxBytes--
		root.mu.Unlock()
	}
	if mode == "takeover" {
		session, _, worker = f.takeoverClosure(t, ctx, session, resources, worker, config, core, source)
		require.NoError(t, runner.Tick(ctx))
	}
	before, err := f.store.Load(ctx)
	require.NoError(t, err)
	_, _, _, selector := before.State().ServiceClosure.Selection()
	if mode == "wrong-selector" {
		selector = strings.Repeat("ab", 32)
	}
	pg.mu.Lock()
	pg.reopenFixture = &serviceReopenPG{mode: "normal", api: f.api, root: root}
	pg.mu.Unlock()
	result, callErr := worker.executeControl(ctx, closureControl(session, config.Instance, lifecycleSequenceAction, selector))
	after, err := f.store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, before.State().Owner, after.State().Owner)
	require.Equal(t, before.State().InitialHeld, after.State().InitialHeld)
	require.Equal(t, before.State().HighWater, after.State().HighWater)
	require.Equal(t, before.State().History, after.State().History)
	pg.mu.Lock()
	opens, renewals := pg.reopenFixture.posts, pg.leaseRenewals
	pg.mu.Unlock()
	require.Zero(t, renewals)
	if mode == "source-drift" || mode == "wrong-selector" {
		require.Error(t, callErr)
		require.Equal(t, before.State(), after.State())
		require.False(t, pg.shared().Observed.AdmissionOpen)
		require.Zero(t, opens)
		return
	}
	require.NoError(t, callErr)
	require.Equal(t, pgexec.Recorded, result.Progress)
	require.Nil(t, after.State().ServiceClosure)
	life := after.State().ServiceLifecycle
	require.NotNil(t, life)
	require.Equal(t, "serving", life.SafetyStage)
	require.True(t, life.Current.BudgetBound())
	require.Equal(t, after.State().Owner.Epoch, life.Current.Snapshot().IssuerFloorEpoch)
	require.True(t, pg.shared().Observed.AdmissionOpen)
	require.Equal(t, 1, opens)
	var archive struct {
		Closed *journal.ServiceClosure `json:"service_closure"`
	}
	require.NoError(t, json.Unmarshal(life.Context, &archive))
	require.NotNil(t, archive.Closed)
	require.Nil(t, archive.Closed.LatestRearm())
	require.Equal(t, before.State().ServiceClosure.Request, archive.Closed.Request)
	// 完成答复丢失后再次确认只读已结清选择和真实 gate，不重复 setter。
	_, err = worker.completeServiceReopen(ctx, archive.Closed.Reopen.CommandSHA256)
	require.NoError(t, err)
	pg.mu.Lock()
	count := pg.reopenFixture.posts
	pg.mu.Unlock()
	require.Equal(t, opens, count)
	if mode == "new-gate" {
		// 原恢复已完成；后继合法门禁代次只改变当前 peer，历史完成证据保留。
		// 当前容量、Root/Host/Runner 和原始预算均由完整生产读者重新核验。
		pg.mu.Lock()
		pg.reopenFixture = nil // 原恢复 peer 已完成，后继关闭使用正常准入处理器。
		pg.gate.Revision++
		pg.mu.Unlock()
		require.NotEqual(t, life.Current.Snapshot().AdmissionRevision, pg.shared().Observed.AdmissionRevision)
		require.NoError(t, worker.inspectIdleService(ctx, after))
		unchanged, err := f.store.Load(ctx)
		require.NoError(t, err)
		require.Equal(t, after.State(), unchanged.State(), "闲置审计不能重写恢复历史")
		pg.mu.Lock()
		renewals = pg.leaseRenewals
		pg.mu.Unlock()
		require.Zero(t, renewals)

		// 历史记录不参与当前续租，当前真实硬限漂移仍由原来源审计关闭服务。
		root.mu.Lock()
		root.view.Actual.MemoryMaxBytes++
		root.mu.Unlock()
		progress, err = worker.Advance(ctx)
		require.NoError(t, err)
		require.Equal(t, pgexec.Recorded, progress)
		closedAgain, err := f.store.Load(ctx)
		require.NoError(t, err)
		require.NotNil(t, closedAgain.State().ServiceClosure)
		require.Equal(t, after.State().InitialHeld, closedAgain.State().InitialHeld)
		require.False(t, pg.shared().Observed.AdmissionOpen)
	}
}

func verifyOpenBudgetTakeover(t *testing.T, ctx context.Context, drift bool, f *businessOwnerTransfer,
	old *Session, config compute.Config, core *kubefake.Clientset, source budget.QualificationSource,
	pg *initialServicePG, root *guestRootFixture, runner *vmguard.Runner) {
	t.Helper()
	before := pg.shared().Observed
	require.True(t, before.AdmissionOpen)
	posts, _, resizes := pg.counts()
	// 两个真实选主会话使用同一 VM、PG peer、预算和 Runner。原 Owner 已退出。
	f.stop(f.active)
	f.active = f.start(ctx)
	next := f.await(ctx, f.active)
	require.Greater(t, next.Actor().Epoch, old.Actor().Epoch)
	resources, err := next.NewResourceWorker(ctx, f.resourceConfig)
	require.NoError(t, err)
	t.Cleanup(resources.CloseIdleConnections)
	worker, err := next.NewProductionPGWorker(ctx, config, resources, core.CoreV1(), source)
	require.NoError(t, err)
	t.Cleanup(worker.CloseIdleConnections)
	require.NoError(t, runner.Tick(ctx))
	s, err := f.store.Load(ctx)
	require.NoError(t, err)
	require.NoError(t, next.Check(ctx))
	require.Equal(t, before, pg.shared().Observed)
	var lag *idlePGFenceNeeded
	require.ErrorAs(t, worker.inspectIdleService(ctx, s), &lag)
	require.Equal(t, before, pg.shared().Observed, "只读核验不能提高写者水位")
	if drift {
		root.mu.Lock()
		root.view.Actual.MemoryMaxBytes++
		root.mu.Unlock()
		handled, _, err := worker.advanceServiceSafety(ctx, "")
		require.True(t, handled)
		require.Error(t, err)
		require.Equal(t, before, pg.shared().Observed, "硬限漂移时不可沿用旧预算接管")
		root.mu.Lock()
		root.view.Actual.MemoryMaxBytes--
		root.mu.Unlock()
	}
	handled, _, err := worker.advanceServiceSafety(ctx, "")
	require.NoError(t, err)
	require.False(t, handled, "本轮接管完成后应允许正常协调继续")
	before.IssuerFloorEpoch = next.Actor().Epoch
	require.Equal(t, before, pg.shared().Observed)
	after, err := f.store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, s.State(), after.State(), "接管不能改写操作、预算或服务历史")
	require.NoError(t, worker.inspectIdleService(ctx, after))
	gatePosts, _, resizePosts := pg.counts()
	require.Equal(t, posts, gatePosts)
	require.Equal(t, resizes, resizePosts)
}

func TestJointIdleProcessRetry(t *testing.T) {
	productionInitialService(t, "enforced-budget-recovery-cache-idle-root")
}

func TestJointIdleDeadline(t *testing.T) {
	productionInitialService(t, "enforced-budget-recovery-cache-idle-root")
}

func TestJointIdleSuspension(t *testing.T) {
	productionInitialService(t, "enforced-budget-recovery-cache-idle-root")
}

func TestAdvanceIdleClosureClock(t *testing.T) {
	productionInitialService(t, "enforced-budget-recovery-cache-idle-root")
}

func TestAdvanceIdleExpired(t *testing.T) {
	productionInitialService(t, "enforced-budget-recovery-cache-idle-root")
}

func TestAdvanceIdleSuspend(t *testing.T) {
	productionInitialService(t, "enforced-budget-recovery-cache-idle-root")
}
