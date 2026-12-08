package dsga

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestScopedPrewarmFreezeRequiresBothDigestsOnCurrentOriginalKey(t *testing.T) {
	binding := Instance{VMUID: "original-vm", ComputeInstanceID: "original-compute", PGBootID: 7}
	key := Key{Instance: binding, IssuerEpoch: 3, Revision: 9, OperationID: OperationID{High: 1}}
	authorization := PrewarmProviderAuthorization{PlanSHA256: strings.Repeat("a", 64), RequestSHA256: strings.Repeat("b", 64)}
	command := CoordinationCommand{ProtocolVersion: 1, Instance: CoordinationBinding(binding), ExpectedOwnerEpoch: 3,
		Action: CoordinationFreezeScopedPrewarm, Key: &key, PrewarmProvider: &authorization}
	require.NoError(t, command.Validate())
	raw, err := json.Marshal(command)
	require.NoError(t, err)
	var decoded CoordinationCommand
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, command, decoded)

	for _, test := range []struct {
		name   string
		change func(*CoordinationCommand)
	}{
		{"missing authorization", func(c *CoordinationCommand) { c.PrewarmProvider = nil }},
		{"missing request", func(c *CoordinationCommand) { c.PrewarmProvider.RequestSHA256 = "" }},
		{"noncanonical plan", func(c *CoordinationCommand) { c.PrewarmProvider.PlanSHA256 = strings.Repeat("A", 64) }},
		{"moved owner", func(c *CoordinationCommand) { c.ExpectedOwnerEpoch++ }},
		{"different PG", func(c *CoordinationCommand) { c.Key.Instance.PGBootID++ }},
		{"legacy action", func(c *CoordinationCommand) { c.Action = CoordinationStartPrewarm }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := command.Clone()
			test.change(&changed)
			require.Error(t, changed.Validate())
			require.NoError(t, command.Validate())
		})
	}
}
