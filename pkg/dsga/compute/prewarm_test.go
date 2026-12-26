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
		negotiated := r.URL.Path == prewarmPath+"/status" || r.URL.Path == prewarmPath+"/cancel"
		header := r.Header.Values("X-Neon-Prewarm-Result")
		if negotiated && (len(header) != 1 || header[0] != "1") || !negotiated && len(header) != 0 {
			t.Error("unexpected prewarm result negotiation", r.URL.Path)
		}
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
		case prewarmPath + "/provider-plan":
			http.Error(w, "no frozen layout", http.StatusConflict)
			return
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
	_, err = client.PrewarmProviderPlan(ctx, intent)
	require.Error(t, err)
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

func TestPrewarmResultTransportPinsOriginalTask(t *testing.T) {
	request, _ := fixtures(t)
	intent := control.PrewarmIntent{ProtocolVersion: 1, Origin: "a4548b83-9c31-43e8-97de-74d1c8bb2312", Key: request.Key}
	result := control.PrewarmResult{Outcome: "completed", TotalPages: 7, InstalledPages: 3, SkippedPages: 4}
	var calls atomic.Int32
	client, _ := newTLSClient(t, func(w http.ResponseWriter, r *http.Request) {
		release := false
		response := control.PrewarmReceipt{ProtocolVersion: 1, Scope: "compute_local_prewarm_task", ReleaseAuthorized: &release,
			Origin: intent.Origin, Key: intent.Key, State: "local_exited", Result: result}
		switch calls.Add(1) {
		case 1:
			response.Key.Instance.PGBootID++
		case 2:
			response.Origin = "22180298-6721-4849-a50c-41e7776c6d45"
		case 3:
			response.State = "running"
		case 4:
			response.Result.InstalledPages++
		case 5:
			response.Result = control.PrewarmResult{}
		case 6:
		default:
			t.Error("unexpected prewarm redispatch")
		}
		reply(w, response)
	})
	ctx := context.Background()
	for i := 0; i < 4; i++ {
		_, err := client.PrewarmStatus(ctx, intent)
		require.Error(t, err)
	}
	old, err := client.PrewarmStatus(ctx, intent)
	require.NoError(t, err)
	require.Zero(t, old.Result)
	// 取消请求与已完成任务交错，必须保留原返回事实。
	ended, err := client.CancelPrewarm(ctx, intent)
	require.NoError(t, err)
	require.Equal(t, result, ended.Result)
	require.EqualValues(t, 6, calls.Load())
}
