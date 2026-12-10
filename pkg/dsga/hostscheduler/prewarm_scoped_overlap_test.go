package hostscheduler

import (
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
)

func TestSchedulerPrewarmOverlapRequiresFrozenScopedPlan(t *testing.T) {
	intent := control.PrewarmIntent{
		ProtocolVersion: 1, Origin: "67ea39b7-f1a9-4a6b-9b70-743e5be998b9",
		Key: control.Key{
			Instance:    control.Instance{VMUID: "original-target", ComputeInstanceID: "original-db", PGBootID: 7},
			IssuerEpoch: 5, Revision: 1, OperationID: control.OperationID{High: 9, Low: 4},
		},
	}
	plan, request := strings.Repeat("ab", 32), strings.Repeat("12", 32)
	selected := originalPrewarmOverlap{intent: intent, planDigest: plan}
	checkpoint := control.PrewarmCheckpoint{
		ProtocolVersion: 1, Incarnation: strings.Repeat("13", 16), Intent: intent,
		Phase: control.PrewarmProviderDispatchPending, ProviderPlanSHA256: plan, ProviderRequestSHA256: request,
	}
	actual, allowed := selected.authorize(&checkpoint)
	require.True(t, allowed)
	require.Equal(t, control.PrewarmProviderAuthorization{PlanSHA256: plan, RequestSHA256: request}, actual)
	for _, mutate := range []func(*control.PrewarmCheckpoint){
		func(c *control.PrewarmCheckpoint) { c.ProviderPlanSHA256 = strings.Repeat("cd", 32) },
		func(c *control.PrewarmCheckpoint) { c.ProviderRequestSHA256 = "" },
		func(c *control.PrewarmCheckpoint) { c.Intent.Key.Instance.PGBootID++ },
		func(c *control.PrewarmCheckpoint) { c.Intent.Origin = "2d892b0e-4a0d-4f14-b742-c2f639486c51" },
		func(c *control.PrewarmCheckpoint) { c.Phase = "local_exited" },
		func(c *control.PrewarmCheckpoint) { c.Phase = "running" },
	} {
		next := checkpoint
		mutate(&next)
		_, allowed := selected.authorize(&next)
		require.False(t, allowed)
	}
	checkpoint.ProviderPlanSHA256, checkpoint.ProviderRequestSHA256 = "", ""
	checkpoint.Phase = control.PrewarmProviderPlanning
	_, allowed = selected.authorize(&checkpoint)
	require.False(t, allowed)
	checkpoint.Phase = "dispatch_pending"
	actual, allowed = selected.authorize(&checkpoint)
	require.True(t, allowed)
	require.Empty(t, actual)
}
