package compute

import (
	"context"
	"encoding/json"
	"net/http"
	"sync/atomic"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
)

func TestPrewarmTransportRetainsOriginalKeyAndNeverGrantsRelease(t *testing.T) {
	request, _ := fixtures(t)
	intent := control.PrewarmIntent{ProtocolVersion: 1, Origin: "a4548b83-9c31-43e8-97de-74d1c8bb2312", Key: request.Key}
	var starts atomic.Int32
	client, _ := newTLSClient(t, func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodGet && r.URL.Path == prewarmPath {
			reply(w, control.PrewarmOrigin{ProtocolVersion: 1, Origin: intent.Origin, Instance: intent.Key.Instance})
			return
		}
		var actual control.PrewarmIntent
		if json.NewDecoder(r.Body).Decode(&actual) != nil || actual != intent || r.Method != http.MethodPost {
			t.Error("prewarm transport changed original intent")
			http.Error(w, "wrong intent", 400)
			return
		}
		state, release := "running", false
		switch r.URL.Path {
		case prewarmPath:
			starts.Add(1)
			w.Header().Set("Content-Type", "application/json")
			w.Header().Set("Cache-Control", "no-store")
			w.WriteHeader(http.StatusAccepted)
			state = "admitted"
		case prewarmPath + "/cancel":
			state, release = "local_exited", true
		case prewarmPath + "/status":
		default:
			t.Error("prewarm transport used unexpected route")
		}
		reply(w, control.PrewarmReceipt{ProtocolVersion: 1, Scope: "compute_local_prewarm_task", ReleaseAuthorized: &release,
			Origin: intent.Origin, Key: intent.Key, State: state})
	})
	ctx := context.Background()
	fact, err := client.PrewarmOrigin(ctx)
	require.NoError(t, err)
	require.Equal(t, intent.Origin, fact.Origin)
	started, err := client.StartPrewarm(ctx, intent)
	require.NoError(t, err)
	require.Equal(t, "admitted", started.State)
	read, err := client.PrewarmStatus(ctx, intent)
	require.NoError(t, err)
	require.Equal(t, "running", read.State)
	_, err = client.CancelPrewarm(ctx, intent)
	require.Error(t, err, "local exit cannot grant any resource release")
	require.EqualValues(t, 1, starts.Load())
}
