package resourceguard

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestCacheCancellationCapabilityCannotProjectLegacyNormalProtocol(t *testing.T) {
	g, _, b, _ := freshBootstrapFixture(t)
	_, err := g.Bootstrap(context.Background(), b)
	require.NoError(t, err)
	v, err := g.InspectState(context.Background())
	require.NoError(t, err)
	old, err := json.Marshal(v)
	require.NoError(t, err)
	require.NotContains(t, string(old), "cache_cancellation_protocol_version")
	v.CacheCancellationProtocolVersion = 1
	require.Error(t, v.Validate(), "generic Root is not the cache3 implementation")
	v.NormalQuotaProtocolVersion, v.ArrayAuthorityProtocolVersion = 3, 1
	require.NoError(t, v.Validate())
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	var restored View
	require.NoError(t, json.Unmarshal(raw, &restored))
	require.Equal(t, v, restored)
	v.CacheCancellationProtocolVersion = 2
	require.Error(t, v.Validate())
	v.CacheCancellationProtocolVersion, v.NormalQuotaProtocolVersion = 1, 1
	require.Error(t, v.Validate(), "normal1 cannot claim the new phase")
}
