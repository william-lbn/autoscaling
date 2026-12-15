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
	require.Equal(t, w.runtimeStatus.AppliedSHA256, choice.policy.digest)
	require.Equal(t, w.runtimeStatus.AppliedGeneration, choice.policy.generation)
	switch f.mode {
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
