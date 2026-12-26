package owner

import (
	"context"
	"encoding/json"
	"os"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/stretchr/testify/require"
)

// 只读同仓初始预算样本，用内存中的日志模型区分关闭意图和已确认关闭。
// 本例不创建 Store、Session 或服务，不派发原生命令。
func TestSuspendedIdleClosureRecoveryActions(t *testing.T) {
	raw, err := os.ReadFile("../journal/testdata/initial-domain.json")
	require.NoError(t, err)
	var source struct {
		Initial budget.Initial                 `json:"initial"`
		Command budget.InitialAdmissionCommand `json:"command"`
		Receipt budget.InitialAdmissionReceipt `json:"receipt"`
	}
	require.NoError(t, json.Unmarshal(raw, &source))
	i := source.Initial
	m, err := journal.New(i.Instance.VMUID, i.Incarnation, "process-a")
	require.NoError(t, err)
	m, err = m.BindResource(m.Owner, i.PGAggregate.Identity)
	require.NoError(t, err)
	m, err = m.BindPG(m.Owner, i.Instance)
	require.NoError(t, err)
	m, err = m.BindInitialBudget(m.Owner, i)
	require.NoError(t, err)
	m, err = m.StartInitialAdmission(m.Owner, source.Command)
	require.NoError(t, err)
	m, err = m.RecordInitialAdmission(m.Owner, source.Receipt)
	require.NoError(t, err)
	request := source.Command.Request
	request.Open = false
	request.Revision++
	pending, err := m.StartServiceClosure(m.Owner, request)
	require.NoError(t, err)
	fact := source.Receipt.Response
	fact.Request = request
	fact.ContextSHA256, err = request.ContextSHA256()
	require.NoError(t, err)
	fact.Disposition = control.AdmissionApplied
	fact.Observed.AdmissionOpen = false
	fact.Observed.AdmissionRevision = request.Revision
	closed, err := pending.RecordServiceClosure(pending.Owner, fact, false)
	require.NoError(t, err)
	require.True(t, closed.HasSettledIdleServiceClosure())
	require.Empty(t, closed.ServiceClosure.SuspensionOperation)
	before := closed.Clone()
	ordinary := new(PGWorker)
	paused := &PGWorker{suspensionOperation: "op_safety_closed_suspension"}
	require.True(t, paused.selectedSafetyClosedSuspension(closed, paused.suspensionOperation))
	require.False(t, paused.selectedSafetyClosedSuspension(closed, "op_other"))
	for _, action := range []control.CoordinationAction{
		control.CoordinationRecoverServiceLifecycle, control.CoordinationRearmService, control.CoordinationReopenService,
	} {
		require.True(t, paused.blocksSuspendedIdleRecovery(closed, action), string(action))
		require.False(t, ordinary.blocksSuspendedIdleRecovery(closed, action), string(action))
		// 未确认的原关闭仍由原协议处理，不能把它视为已确认的暂停排空。
		require.False(t, paused.blocksSuspendedIdleRecovery(pending, action), string(action))
		require.False(t, paused.blocksSuspendedIdleRecovery(m, action), string(action))
	}
	for _, action := range []control.CoordinationAction{
		control.CoordinationState, control.CoordinationResourceState, control.CoordinationSuspendCompute,
		control.CoordinationObserveSuspendedDrain, control.CoordinationContinueServiceClosure,
		control.CoordinationReplayServiceClosure, control.CoordinationObserveServiceRearm,
		control.CoordinationObserveServiceReopen, control.CoordinationCloseServiceReopen,
		control.CoordinationCompleteServiceReopen, control.CoordinationRetryServiceReopen,
	} {
		require.False(t, paused.blocksSuspendedIdleRecovery(closed, action), string(action))
	}
	require.Equal(t, before, closed)
}

func TestComputeSuspensionReconcilesBeforeAndAfterNativeWrite(t *testing.T) {
	for _, mode := range []string{"compute-suspension-before", "compute-suspension-after", "compute-suspension-safety-closed"} {
		t.Run(mode, func(t *testing.T) { productionInitialService(t, mode) })
	}
}

func verifyComputeSuspensionRecovery(t *testing.T, ctx context.Context, mode string, store *journal.Store, worker *PGWorker, pg *initialServicePG) {
	t.Helper()
	if mode == "compute-suspension-safety-closed" {
		verifySafetyClosedComputeSuspension(t, ctx, store, worker, pg)
		return
	}
	const operation = "op_suspension_test"
	before, err := store.Load(ctx)
	require.NoError(t, err)
	posts, queries, _ := pg.counts()
	progress, err := worker.suspendCompute(ctx, before, operation)
	require.NoError(t, err)
	require.Equal(t, pgexec.Recorded, progress)
	frozen, err := store.Load(ctx)
	require.NoError(t, err)
	closing := frozen.State().ServiceClosure
	require.NotNil(t, closing)
	require.Equal(t, operation, closing.SuspensionOperation)
	require.True(t, closing.Pending())
	currentPosts, _, _ := pg.counts()
	require.Equal(t, posts, currentPosts, "persisting the close consumed the native call's deadline")

	timeoutBefore := mode == "compute-suspension-before"
	pg.faults(timeoutBefore, !timeoutBefore)
	progress, err = worker.suspendCompute(ctx, frozen, operation)
	require.Error(t, err)
	require.Equal(t, pgexec.AwaitingFact, progress)
	pg.faults(false, false)
	retained, err := store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, closing, retained.State().ServiceClosure)
	progress, err = worker.suspendCompute(ctx, retained, operation)
	require.NoError(t, err)
	require.Equal(t, pgexec.Recorded, progress)
	settled, err := store.Load(ctx)
	require.NoError(t, err)
	closed := settled.State().ServiceClosure
	require.False(t, closed.Pending())
	require.Equal(t, closing.Request, closed.Request)
	require.Equal(t, closing.CommandSHA256, closed.CommandSHA256)
	require.Equal(t, before.State().InitialHeld, settled.State().InitialHeld)
	require.False(t, pg.shared().Observed.AdmissionOpen)
	currentPosts, currentQueries, _ := pg.counts()
	expected := posts + 1
	if timeoutBefore {
		expected++
	}
	require.Equal(t, expected, currentPosts)
	require.GreaterOrEqual(t, currentQueries-queries, 2)

	instance, epoch := worker.Binding()
	confirmed := *closed.Receipt
	require.False(t, mayReplayComputeSuspension(closing.Request, instance, epoch, confirmed))
	confirmed.Disposition = control.AdmissionNotFound
	confirmed.Observed.AdmissionRevision = closing.Request.Revision - 1
	require.True(t, mayReplayComputeSuspension(closing.Request, instance, epoch, confirmed))
	confirmed.Observed.IssuerFloorEpoch++
	require.False(t, mayReplayComputeSuspension(closing.Request, instance, epoch, confirmed))

	pg.mu.Lock()
	pg.drainClients = 1
	pg.mu.Unlock()
	progress, err = worker.suspendCompute(ctx, settled, operation)
	require.ErrorIs(t, err, ErrServiceSafety)
	require.Equal(t, pgexec.AwaitingFact, progress)
	require.Nil(t, worker.suspensionDrain)
	pg.mu.Lock()
	pg.drainClients = 0
	pg.mu.Unlock()
	progress, err = worker.suspendCompute(ctx, settled, operation)
	require.NoError(t, err)
	require.Equal(t, pgexec.Reconciled, progress)
	require.NotNil(t, worker.suspensionDrain)
	actual, err := store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, settled.State(), actual.State(), "waiting for clients changed ownership or rewrote the close")
}

func verifySafetyClosedComputeSuspension(t *testing.T, ctx context.Context, store *journal.Store, worker *PGWorker, pg *initialServicePG) {
	t.Helper()
	const operation = "op_safety_closed_suspension"
	before, err := store.Load(ctx)
	require.NoError(t, err)
	budget, err := before.State().ServiceBudgetID()
	require.NoError(t, err)
	instance, epoch := worker.Binding()
	observed := pg.shared().Observed
	request := control.AdmissionRequest{ProtocolVersion: 1, Instance: instance, IssuerEpoch: epoch,
		Revision: observed.AdmissionRevision + 1, ExpectedCapacityGeneration: observed.CapacityGeneration,
		Open: false, BudgetCommitmentID: budget}
	selected, _, err := store.StartServiceClosure(ctx, before, before.State().Owner, request)
	require.NoError(t, err)
	fact, err := worker.client.SetAdmission(ctx, request)
	require.NoError(t, err)
	closed, err := store.RecordServiceClosure(ctx, selected, selected.State().Owner, fact, false)
	require.NoError(t, err)
	require.True(t, closed.State().HasSettledIdleServiceClosure())
	posts, _, _ := pg.counts()
	_, err = worker.suspendCompute(ctx, closed, operation)
	require.ErrorIs(t, err, ErrServiceSafety, "an arbitrary management request is not the accepted runtime selection")
	worker.suspensionOperation = operation
	// 排空前后均使用原关闭的完整摘要，拒绝不得推进日志或打开 PG 门禁。
	assertSuspended := func() {
		t.Helper()
		for _, action := range []control.CoordinationAction{
			control.CoordinationRecoverServiceLifecycle, control.CoordinationRearmService, control.CoordinationReopenService,
		} {
			cmd := closureControl(worker.session, instance, action, closed.State().ServiceClosure.CommandSHA256)
			require.NoError(t, cmd.Validate())
			result, err := worker.executeControl(ctx, cmd)
			require.ErrorIs(t, err, ErrServiceSafety)
			require.Equal(t, pgexec.AwaitingFact, result.Progress)
			require.Nil(t, result.State)
		}
		current, err := store.Load(ctx)
		require.NoError(t, err)
		require.Equal(t, closed.ResourceVersion(), current.ResourceVersion())
		require.Equal(t, closed.State(), current.State())
		require.False(t, pg.shared().Observed.AdmissionOpen)
	}
	assertSuspended()
	pg.mu.Lock()
	pg.drainClients = 1
	pg.mu.Unlock()
	_, err = worker.suspendCompute(ctx, closed, operation)
	require.ErrorIs(t, err, ErrServiceSafety)
	require.Nil(t, worker.suspensionDrain)
	pg.mu.Lock()
	pg.drainClients = 0
	pg.mu.Unlock()
	progress, err := worker.suspendCompute(ctx, closed, operation)
	require.NoError(t, err)
	require.Equal(t, pgexec.Reconciled, progress)
	require.NotNil(t, worker.suspensionDrain)
	assertSuspended()
	require.NoError(t, closed.State().CheckClosedSafetyDrain(*worker.suspensionDrain))
	require.Error(t, closed.State().CheckComputeSuspensionDrain(operation, *worker.suspensionDrain), "original safety close was not relabelled")
	for _, mutate := range []func(*control.PreparedResponse){
		func(f *control.PreparedResponse) { f.PreparedSlots++ },
		func(f *control.PreparedResponse) { f.Connections.Work.ClientProcesses++ },
		func(f *control.PreparedResponse) { f.Connections.Work.Observed.AdmissionRevision++ },
		func(f *control.PreparedResponse) { f.Connections.Work.Observed.IssuerFloorEpoch++ },
		func(f *control.PreparedResponse) { f.Connections.Work.Observed.Instance.PGBootID++ },
	} {
		changed := *worker.suspensionDrain
		mutate(&changed)
		require.Error(t, closed.State().CheckClosedSafetyDrain(changed))
	}
	after, err := store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, closed.State(), after.State(), "suspension rewrote original closure, ownership or budget")
	currentPosts, _, _ := pg.counts()
	require.Equal(t, posts, currentPosts, "observing a safety-closed drain dispatched another native setter")
	require.False(t, pg.shared().Observed.AdmissionOpen)
}
