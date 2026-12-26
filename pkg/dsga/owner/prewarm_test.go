package owner

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/stretchr/testify/require"
)

// Use the actual serial Owner loop and generated Kubernetes client. The native
// transport simulates the response to an earlier start whose result was lost.
func TestOwnedPrewarmReplaysStatusAfterLostStartAndCancelsOnlyOriginal(t *testing.T) {
	api, store, coord := newAPI(t)
	elector, err := New(coord, store, testOptions())
	require.NoError(t, err)
	ctx, stop := context.WithTimeout(context.Background(), 8*time.Second)
	defer stop()
	err = elector.Run(ctx, func(ctx context.Context, session *Session) error {
		request := pgRequest(t, session.Actor())
		original := control.PrewarmCheckpoint{ProtocolVersion: 1, Incarnation: store.Binding().Incarnation,
			Phase: "dispatch_pending", Intent: control.PrewarmIntent{ProtocolVersion: 1, Key: request.Key,
				Origin: "a4548b83-9c31-43e8-97de-74d1c8bb2312"}}
		var queries, cancels, starts atomic.Int32
		config := pgConfig(t, request, func(w http.ResponseWriter, r *http.Request) {
			var incoming control.PrewarmIntent
			if json.NewDecoder(r.Body).Decode(&incoming) != nil || incoming != original.Intent {
				t.Error("native received a substituted prewarm intent")
				http.Error(w, "wrong original", 400)
				return
			}
			state := "running"
			var result control.PrewarmResult
			switch r.URL.Path {
			case "/dsg/v1/cache/prewarm":
				starts.Add(1)
				http.Error(w, "start must not be dispatched again", 409)
				return
			case "/dsg/v1/cache/prewarm/status":
				queries.Add(1)
				if cancels.Load() > 0 {
					state = "local_exited"
					result = control.PrewarmResult{Outcome: "cancelled"}
				}
			case "/dsg/v1/cache/prewarm/cancel":
				cancels.Add(1)
				current, readErr := store.Load(r.Context())
				if readErr != nil {
					http.Error(w, "no persisted cancellation", 409)
					return
				}
				persisted, readErr := current.Prewarm()
				if readErr != nil || persisted == nil || persisted.Phase != "cancel_pending" || persisted.Intent != incoming {
					t.Error("native cancel preceded its durable original checkpoint")
					http.Error(w, "invalid cancellation checkpoint", 409)
					return
				}
				state = "stop_requested"
			default:
				t.Error("unexpected prewarm path", r.URL.Path)
				http.Error(w, "wrong route", 404)
				return
			}
			noRelease := false
			pgReply(w, control.PrewarmReceipt{ProtocolVersion: 1, Scope: "compute_local_prewarm_task",
				ReleaseAuthorized: &noRelease, Origin: incoming.Origin, Key: incoming.Key, State: state, Result: result})
		})
		worker, err := session.NewPGWorker(ctx, config)
		require.NoError(t, err)
		defer worker.CloseIdleConnections()
		worker.qualification = &budget.QualificationSource{}
		snapshot, err := store.Load(ctx)
		require.NoError(t, err)
		_, err = worker.controlPrewarm(ctx, snapshot, control.CoordinationStartPrewarm, request.Key)
		require.ErrorContains(t, err, "requires the Host budget reader")
		worker.qualification = nil
		afterDeniedStart, err := store.Load(ctx)
		require.NoError(t, err)
		missing, err := afterDeniedStart.Prewarm()
		require.NoError(t, err)
		require.Nil(t, missing)
		raw, err := json.Marshal(original)
		require.NoError(t, err)
		api.mu.Lock()
		api.vm.Annotations[control.PrewarmOwnerAnnotation] = string(raw)
		api.mu.Unlock()

		endpoint := worker.NewControlEndpoint()
		run, halt := context.WithCancel(ctx)
		defer halt()
		done := make(chan error, 1)
		go func() { done <- worker.Run(run, PGLoopOptions{Control: endpoint, PollInterval: 5 * time.Millisecond}) }()
		command := control.CoordinationCommand{ProtocolVersion: 1, Instance: control.CoordinationBinding(request.Key.Instance),
			ExpectedOwnerEpoch: session.Actor().Epoch, Action: control.CoordinationStartPrewarm, Key: &request.Key}
		first, err := endpoint.Submit(ctx, command)
		require.NoError(t, err)
		require.Equal(t, "running", first.Prewarm.Phase)
		wrong := command.Clone()
		wrong.Key.OperationID.Low++
		wrong.Action = control.CoordinationCancelPrewarm
		_, err = endpoint.Submit(ctx, wrong)
		require.Error(t, err)
		command.Action = control.CoordinationCancelPrewarm
		cancelled, err := endpoint.Submit(ctx, command)
		require.NoError(t, err)
		require.Equal(t, "stop_requested", cancelled.Prewarm.Phase)
		command.Action = control.CoordinationStatusPrewarm
		ended, err := endpoint.Submit(ctx, command)
		require.NoError(t, err)
		require.Equal(t, "local_exited", ended.Prewarm.Phase)
		require.Equal(t, original.Intent, ended.Prewarm.Intent)
		require.Equal(t, control.PrewarmResult{Outcome: "cancelled"}, ended.Prewarm.Result)
		stored, err := store.Load(ctx)
		require.NoError(t, err)
		checkpoint, err := stored.Prewarm()
		require.NoError(t, err)
		require.Equal(t, ended.Prewarm, checkpoint)
		replay, err := endpoint.Submit(ctx, command)
		require.NoError(t, err)
		require.Equal(t, checkpoint, replay.Prewarm)
		require.Zero(t, starts.Load())
		require.EqualValues(t, 1, cancels.Load())
		require.EqualValues(t, 2, queries.Load())
		halt()
		require.ErrorIs(t, <-done, context.Canceled)
		return nil
	})
	require.NoError(t, err)
}
