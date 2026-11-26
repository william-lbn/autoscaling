package dsga

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestMigrationCoordinationOnlyAcceptsActualCRDSelector(t *testing.T) {
	c := CoordinationCommand{ProtocolVersion: 1, Instance: CoordinationBinding{VMUID: "vm", ComputeInstanceID: "compute", PGBootID: 7}, ExpectedOwnerEpoch: 1, Action: CoordinationBeginMigration, Migration: &MigrationSelector{Name: "migration-original", UID: "actual-uid"}}
	require.NoError(t, c.Validate())
	copy := c.Clone()
	copy.Migration.UID = "replacement"
	require.NotEqual(t, c.Migration.UID, copy.Migration.UID)
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	var restored CoordinationCommand
	require.NoError(t, json.Unmarshal(raw, &restored))
	require.Equal(t, c, restored)
	for _, mode := range []string{"missing", "request", "key", "selector", "allocation", "other-action", "root-zero-boot"} {
		t.Run(mode, func(t *testing.T) {
			v := c.Clone()
			switch mode {
			case "missing":
				v.Migration = nil
			case "request":
				v.Request = &Request{}
			case "key":
				v.Key = &Key{}
			case "selector":
				v.Selector = "self-reported-source"
			case "allocation":
				v.Allocation = &CacheAllocationChoice{}
			case "other-action":
				v.Action = CoordinationState
			case "root-zero-boot":
				v.Instance.PGBootID = 0
			}
			require.Error(t, v.Validate())
		})
	}
	require.Error(t, json.Unmarshal([]byte(`{"name":"migration","uid":"actual","source":{"idle":true}}`), new(MigrationSelector)))
}
