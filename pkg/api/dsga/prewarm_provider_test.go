package dsga

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrewarmProviderPlanValidatesRustGolden(t *testing.T) {
	raw := []byte(`{
		"protocol_version":1, "scope":"compute_prewarm_provider_plan",
		"origin":"a4548b83-9c31-43e8-97de-74d1c8bb2312",
		"key":{
			"instance":{"vm_uid":"original-vm","compute_instance_id":"original-compute","pg_boot_id":"742"},
			"issuer_epoch":"3","revision":"12","operation_id":{"high":"26","low":"117"}
		},
		"operation_digest":"2ebd9f9886e4dc2dc24f2d881b79e960eeaa13f8756b7dddb9092cafa7a6771c",
		"tenant_id":"11111111111111111111111111111111",
		"timeline_id":"22222222222222222222222222222222",
		"shard_count":2,"stripe_size":64,"shards":["0002","0102"]
	}`)
	var plan PrewarmProviderPlan
	require.NoError(t, json.Unmarshal(raw, &plan))
	intent := PrewarmIntent{ProtocolVersion: 1, Origin: plan.Origin, Key: plan.Key}
	require.NoError(t, plan.Validate(intent))
	foreign := plan
	foreign.TimelineID = "33333333333333333333333333333333"
	require.Error(t, foreign.Validate(intent))
	foreign = plan
	foreign.Shards = []string{"0002", "0002"}
	require.Error(t, foreign.Validate(intent))
	foreign = plan
	foreign.Key.Instance.PGBootID++
	require.Error(t, foreign.Validate(intent))
	foreign = plan
	replacedStripe := uint32(128)
	foreign.StripeSize = &replacedStripe
	require.Error(t, foreign.Validate(intent))

	command := CoordinationCommand{
		ProtocolVersion: 1, Instance: CoordinationBinding(intent.Key.Instance),
		ExpectedOwnerEpoch: intent.Key.IssuerEpoch, Action: CoordinationPrewarmProviderPlan,
		Key: &intent.Key,
	}
	require.NoError(t, command.Validate())
	command.ExpectedOwnerEpoch++
	require.Error(t, command.Validate())
}
