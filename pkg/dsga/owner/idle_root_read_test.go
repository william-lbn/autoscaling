package owner

import (
	"context"
	"errors"
	"strconv"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
)

func TestIdleRootReadNativeAdmissionPolicies(t *testing.T) {
	for _, policy := range []string{"budget", "timed"} {
		t.Run(policy, func(t *testing.T) { productionInitialService(t, "service-diagnostic-idle-reobserve-"+policy) })
	}
}

func verifyIdleRootSameSession(t *testing.T, ctx context.Context, store *journal.Store, w *PGWorker, root *guestRootFixture, mode string) {
	before, err := store.Load(ctx)
	require.NoError(t, err)
	require.Nil(t, before.State().ServiceClosure)
	root.mu.Lock()
	root.idleReadPath = "/dsg/v1/resource/state"
	root.idleReadStatus = 503
	if mode == "service-diagnostic-idle-reobserve-budget" {
		root.idleReadPath = "/dsg/v1/resource/process"
		root.idleReadStatus = 401
	}
	posts := root.posts
	root.mu.Unlock()
	err = w.inspectIdleService(ctx, before)
	require.NoError(t, err)
	after, err := store.Load(ctx)
	require.NoError(t, err)
	require.Equal(t, before.State().Owner, after.State().Owner)
	require.Nil(t, after.State().ServiceClosure)
	require.Equal(t, before.State().Sequence, after.State().Sequence)
	root.mu.Lock()
	defer root.mu.Unlock()
	require.Zero(t, root.idleReadStatus)
	require.Equal(t, posts, root.posts)
}

func TestIdleRootReadStopsOnPermanentFailureOrLostAuthority(t *testing.T) {
	for _, status := range []int{0, 200, 400, 403, 404, 409, 422, 500} {
		called := 0
		failure := &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: status}
		_, err := reobserveIdleRoot(t.Context(), func(context.Context) (idleRootFacts, error) {
			called++
			return idleRootFacts{stage: "root_state_read"}, failure
		}, func(context.Context) error { t.Fatal("re-observed a permanent failure"); return nil })
		require.Same(t, failure, err)
		require.Equal(t, 1, called)
	}
	for _, status := range []int{401, 502, 503, 504} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			t.Parallel()
			calls := 0
			checks := 0
			lost := errors.New("original owner moved")
			failure := &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: status}
			_, err := reobserveIdleRoot(t.Context(), func(context.Context) (idleRootFacts, error) {
				calls++
				return idleRootFacts{stage: "root_state_read"}, failure
			}, func(context.Context) error {
				checks++
				if checks == 2 {
					return lost
				}
				return nil
			})
			require.Same(t, lost, err)
			require.Equal(t, 1, calls)
		})
	}
}

func TestIdleRootReadKeepsOriginalTimeBound(t *testing.T) {
	t.Parallel()
	start := time.Now()
	var firstRead time.Time
	calls := 0
	failure := &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: 503}
	stop := errors.New("end observation after checking the bound")
	_, err := reobserveIdleRoot(t.Context(), func(context.Context) (idleRootFacts, error) {
		calls++
		firstRead = time.Now()
		// Keep the two possible deadline anchors distinct even on a fast runner.
		time.Sleep(time.Millisecond)
		return idleRootFacts{stage: "root_state_read"}, failure
	}, func(ctx context.Context) error {
		deadline, ok := ctx.Deadline()
		require.True(t, ok)
		require.False(t, deadline.Before(start.Add(14*time.Second)))
		require.False(t, deadline.After(firstRead.Add(14*time.Second)))
		return stop
	})
	require.ErrorIs(t, err, stop)
	require.Equal(t, 1, calls)
}
