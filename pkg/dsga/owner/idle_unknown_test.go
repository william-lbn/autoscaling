package owner

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
	"github.com/stretchr/testify/require"
)

// The same fixture also runs ordinary successful recoveries. Key the injection
// by test identity and fail if either hook is missing, even after a test rename.
var idleUnknownCases sync.Map

type idleUnknownCase struct {
	mode                    string
	changed, observed, done atomic.Bool
}

func TestAdvanceIdleUnknown(t *testing.T) {
	for _, mode := range []string{"start-reply", "setter-reply", "generation", "boot"} {
		t.Run(mode, func(t *testing.T) {
			f := &idleUnknownCase{mode: mode}
			idleUnknownCases.Store(t, f)
			defer idleUnknownCases.Delete(t)
			productionInitialService(t, "enforced-budget-recovery-cache-idle-root")
			require.True(t, f.done.Load(), "fault path was never exercised")
		})
	}
}

func prepareIdleUnknown(t *testing.T, w *PGWorker) {
	v, ok := idleUnknownCases.Load(t)
	if !ok {
		return
	}
	f := v.(*idleUnknownCase)
	b := w.session.binding
	instance, _ := w.Binding()
	base := runtimeselection.Selection{
		ProtocolVersion: 3, Namespace: b.Namespace, Name: b.Name, Incarnation: b.Incarnation,
		Generation: 2, Instance: instance, Qualification: *w.qualification,
		CacheAllocationQualification: w.cacheAllocationSource, CacheAutomatic: &w.cacheAutomatic.config,
	}
	require.NoError(t, base.Validate())
	next := base
	if f.mode == "generation" {
		next.Generation++
	} else if f.mode == "boot" {
		// The fixture may already use the maximum boot identifier.
		next.Instance.PGBootID = 1
		if base.Instance.PGBootID == 1 {
			next.Instance.PGBootID = 2
		}
		require.NotEqual(t, base.Instance.PGBootID, next.Instance.PGBootID)
		require.NotZero(t, next.Instance.PGBootID)
	}
	require.NoError(t, next.Validate())
	w.runtimeStatus = &runtimeselection.Status{State: "applied", AppliedGeneration: base.Generation,
		DesiredGeneration: base.Generation, AppliedSHA256: base.Digest(), DesiredSHA256: base.Digest()}
	w.runtimeNext = time.Now().Add(time.Hour)
	w.runtimeReader = func(context.Context) (*runtimeselection.Selection, error) {
		if f.changed.Load() {
			f.observed.Store(true)
			return &next, nil
		}
		return &base, nil
	}
}

func exerciseIdleUnknown(t *testing.T, ctx context.Context, api *ownerAPI, store *journal.Store,
	w *PGWorker, pg *initialServicePG, root *guestRootFixture, closed *journal.Snapshot) bool {
	v, ok := idleUnknownCases.Load(t)
	if !ok {
		return false
	}
	f := v.(*idleUnknownCase)
	choice := w.idleRootRecovery
	require.NotNil(t, choice)
	require.NotNil(t, closed.State().ServiceClosure)
	require.Equal(t, closed.State().ServiceClosure.StartedSequence, choice.closeSequence)
	require.False(t, choice.selectedAt.IsZero())
	require.Equal(t, min(choice.policy.gap, choice.policy.request), choice.deadline.Sub(choice.selectedAt))
	require.Equal(t, choice.policy.request, choice.completionDeadline.Sub(choice.selectedAt))
	require.Equal(t, w.runtimeStatus.AppliedSHA256, choice.policy.digest)
	require.Equal(t, w.runtimeStatus.AppliedGeneration, choice.policy.generation)
	switch f.mode {
	case "intent-generation", "setter-suspend", "record-unavailable", "policy-unchanged":
		verifyIdleReopenSelection(t, f.mode, ctx, store, w, pg, root, closed)
		f.done.Store(true)
		return true
	case "start-reply":
		api.mu.Lock()
		api.abortIdleStartReply = true
		api.mu.Unlock()
	case "setter-reply":
		pg.mu.Lock()
		pg.reopenFixture.mode = "abort-idle-setter"
		pg.mu.Unlock()
	case "generation", "boot":
		root.mu.Lock()
		root.afterProcess = func() { f.changed.Store(true) }
		root.mu.Unlock()
	default:
		t.Fatal("missing fault")
	}
	choice.nextRead = time.Now().Add(-time.Second)
	progress, err := w.Advance(ctx)
	require.ErrorIs(t, err, ErrServiceSafety)
	require.Equal(t, pgexec.AwaitingFact, progress)
	require.Nil(t, w.idleRootRecovery)
	pending, err := store.Load(ctx)
	require.NoError(t, err)
	c := pending.State().ServiceClosure
	require.NotNil(t, c)
	require.Equal(t, choice.selector, c.CommandSHA256)
	require.Equal(t, choice.owner, pending.State().Owner)
	require.Equal(t, choice.instance, *pending.State().PGInstance)
	checkPeer := func(posts, queries int) {
		t.Helper()
		pg.mu.Lock()
		defer pg.mu.Unlock()
		peer := pg.reopenFixture
		require.Equal(t, posts, peer.posts)
		require.Equal(t, queries, peer.queries)
		require.Zero(t, peer.closes)
		require.Zero(t, peer.renewals)
	}
	if f.mode == "generation" || f.mode == "boot" {
		require.True(t, f.changed.Load())
		require.True(t, f.observed.Load(), "must read live selection after process audit")
		require.Equal(t, closed.ResourceVersion(), pending.ResourceVersion())
		require.Equal(t, closed.State(), pending.State())
		require.False(t, pg.shared().Observed.AdmissionOpen)
		checkPeer(0, 0)
		f.done.Store(true)
		return true
	}
	r := c.Reopen
	require.NotNil(t, r)
	require.Equal(t, journal.Unconfirmed, r.Phase)
	require.Nil(t, r.Receipt)
	require.Nil(t, r.Closing)
	require.Equal(t, choice.owner, r.Origin)
	require.True(t, r.Request.Open)
	posts := 0
	if f.mode == "setter-reply" {
		posts = 1
		pg.mu.Lock()
		aborted := pg.reopenFixture.setterFault
		pg.mu.Unlock()
		require.True(t, aborted)
	} else {
		api.mu.Lock()
		armed := api.abortIdleStartReply
		api.mu.Unlock()
		require.False(t, armed)
	}
	require.Equal(t, posts == 1, pg.shared().Observed.AdmissionOpen)
	checkPeer(posts, 0)
	progress, err = w.Advance(ctx)
	if posts == 0 {
		require.ErrorIs(t, err, ErrServiceSafety)
		require.Equal(t, pgexec.AwaitingFact, progress)
	} else {
		require.NoError(t, err)
		require.Equal(t, pgexec.Recorded, progress)
	}
	require.Nil(t, w.idleRootRecovery)
	checkPeer(posts, 1)
	after, err := store.Load(ctx)
	require.NoError(t, err)
	outer := after.State().ServiceClosure
	require.NotNil(t, outer)
	require.Equal(t, choice.selector, outer.CommandSHA256)
	require.NotNil(t, outer.Reopen)
	require.Equal(t, r.CommandSHA256, outer.Reopen.CommandSHA256)
	require.Equal(t, r.Request, outer.Reopen.Request)
	if posts == 0 {
		require.Equal(t, pending.ResourceVersion(), after.ResourceVersion())
		require.Equal(t, pending.State(), after.State())
	} else {
		require.Equal(t, journal.Settled, outer.Reopen.Phase)
		require.True(t, outer.Reopen.Query)
		require.NotNil(t, outer.Reopen.Receipt)
		require.True(t, outer.Reopen.Receipt.Confirms())
	}
	f.done.Store(true)
	return true
}

// Exercise the same admitted cache owner, native peer, closure and WAL used by
// TestAdvanceIdleUnknown. Only the independent runtime selection changes.
func TestAdvanceIdleReopenSelection(t *testing.T) {
	for _, mode := range []string{"intent-generation", "setter-suspend", "record-unavailable", "policy-unchanged"} {
		t.Run(mode, func(t *testing.T) {
			f := &idleUnknownCase{mode: mode}
			idleUnknownCases.Store(t, f)
			defer idleUnknownCases.Delete(t)
			productionInitialService(t, "enforced-budget-recovery-cache-idle-root")
			require.True(t, f.done.Load(), "selection path was not exercised")
		})
	}
}

func verifyIdleReopenSelection(t *testing.T, mode string, ctx context.Context, store *journal.Store,
	w *PGWorker, pg *initialServicePG, root *guestRootFixture, closed *journal.Snapshot) {
	t.Helper()
	choice := w.idleRootRecovery
	first, total := choice.deadline, choice.completionDeadline
	original := w.runtimeReader
	var processReads atomic.Int32
	root.mu.Lock()
	previous := root.afterProcess
	root.afterProcess = func() { processReads.Add(1) }
	root.mu.Unlock()
	defer func() {
		root.mu.Lock()
		root.afterProcess = previous
		root.mu.Unlock()
		w.runtimeReader = original
	}()

	// The process callback runs in the HTTP peer. A fresh selection must follow
	// each completed native audit, even though runtimeNext is an hour away.
	var seen []int32
	w.runtimeReader = func(call context.Context) (*runtimeselection.Selection, error) {
		n := processReads.Load()
		seen = append(seen, n)
		deadline, ok := call.Deadline()
		require.True(t, ok)
		want := total
		if n == 1 {
			want = first
		}
		if earlier, ok := ctx.Deadline(); ok && earlier.Before(want) {
			want = earlier
		}
		require.True(t, deadline.Equal(want), "audit %d reset the original deadline", n)
		base, err := original(call)
		require.NoError(t, err)
		require.NotNil(t, base)
		selected := *base
		switch {
		case mode == "intent-generation" && n >= 2:
			selected.Generation++
		case mode == "setter-suspend" && n >= 3:
			selected.Generation++
			selected.SuspensionOperation = "op_suspend"
		case mode == "record-unavailable" && n >= 4:
			return nil, ErrServiceSafety
		}
		require.NoError(t, selected.Validate())
		return &selected, nil
	}

	choice.nextRead = time.Now().Add(-time.Second)
	progress, advanceErr := w.Advance(ctx)
	require.Nil(t, w.idleRootRecovery)
	after, err := store.Load(ctx)
	require.NoError(t, err)
	m := after.State()
	require.Equal(t, choice.owner, m.Owner)
	require.NotNil(t, m.PGInstance)
	require.Equal(t, choice.instance, *m.PGInstance)
	require.Equal(t, closed.State().InitialHeld, m.InitialHeld)
	require.Equal(t, closed.State().History, m.History)
	require.Nil(t, m.Active)
	checkPeer := func(opens, closes, queries int) {
		t.Helper()
		pg.mu.Lock()
		defer pg.mu.Unlock()
		peer := pg.reopenFixture
		require.Equal(t, opens, peer.posts)
		require.Equal(t, closes, peer.closes)
		require.Equal(t, queries, peer.queries)
		require.Zero(t, peer.renewals)
	}
	if mode == "policy-unchanged" {
		require.NoError(t, advanceErr)
		require.Equal(t, pgexec.Recorded, progress)
		require.Equal(t, []int32{1, 2, 3, 4}, seen)
		require.Nil(t, m.ServiceClosure)
		require.NotNil(t, m.ServiceLifecycle)
		require.Equal(t, "serving", m.ServiceLifecycle.SafetyStage)
		require.True(t, pg.shared().Observed.AdmissionOpen)
		checkPeer(1, 0, 0)
		return
	}
	require.ErrorIs(t, advanceErr, ErrServiceSafety)
	require.Equal(t, pgexec.AwaitingFact, progress)
	require.NotNil(t, m.ServiceClosure)
	require.Equal(t, choice.selector, m.ServiceClosure.CommandSHA256)
	require.Equal(t, closed.State().ServiceLifecycle, m.ServiceLifecycle)
	r := m.ServiceClosure.Reopen
	require.NotNil(t, r)
	require.True(t, r.Request.Open)
	require.Equal(t, choice.owner, r.Origin)
	require.False(t, pg.shared().Observed.AdmissionOpen)
	opens, closes, queries := 0, 0, 0
	if mode == "intent-generation" {
		require.Equal(t, []int32{1, 2}, seen)
		require.Equal(t, journal.Unconfirmed, r.Phase)
		require.Nil(t, r.Receipt)
		require.Nil(t, r.Closing)
		queries = 1
	} else {
		opens, closes = 1, 1
		require.NotNil(t, r.Closing)
		require.NotNil(t, r.Closing.Close)
		require.NotNil(t, r.Closing.Close.Original)
		require.Equal(t, r.Request, *r.Closing.Close.Original)
		require.Equal(t, journal.Settled, r.Closing.Close.Phase)
		require.NotNil(t, r.Closing.Close.ClosureReceipt)
		if mode == "setter-suspend" {
			require.Equal(t, []int32{1, 2, 3}, seen)
			require.Equal(t, journal.Unconfirmed, r.Phase)
			require.Nil(t, r.Receipt)
		} else {
			require.Equal(t, []int32{1, 2, 3, 4}, seen)
			require.Equal(t, journal.Settled, r.Phase)
			require.NotNil(t, r.Receipt)
			require.True(t, r.Receipt.Confirms())
		}
	}
	checkPeer(opens, closes, 0)
	// Ordinary polling can only query the exact original unknown. A completed
	// protective close must not trigger a retry, a fresh setter or completion.
	progress, err = w.Advance(ctx)
	require.ErrorIs(t, err, ErrServiceSafety)
	require.Equal(t, pgexec.AwaitingFact, progress)
	require.Nil(t, w.idleRootRecovery)
	checkPeer(opens, closes, queries)
	latest, err := store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, after.ResourceVersion(), latest.ResourceVersion())
	require.Equal(t, m, latest.State())
}

func TestIdleReopenCompletionBounds(t *testing.T) {
	owner, stop := context.WithCancel(context.Background())
	defer stop()
	w := &PGWorker{session: &Session{ctx: owner}}
	now := time.Now()
	end := now.Add(time.Minute)
	require.True(t, w.idleCompletionCurrent(context.Background(), end))
	require.False(t, w.idleCompletionCurrent(context.Background(), now))
	expired, cancel := context.WithDeadline(context.Background(), now)
	defer cancel()
	require.False(t, w.idleCompletionCurrent(expired, end))
	stop()
	require.False(t, w.idleCompletionCurrent(context.Background(), end))
}
