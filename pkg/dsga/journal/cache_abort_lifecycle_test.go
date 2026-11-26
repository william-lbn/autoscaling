package journal

import (
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestAllocationRetainedPartialCancellationPreservesOriginalPlan(t *testing.T) {
	m, c, r := partialCapacityAllocationFixture(t, true)
	require.EqualValues(t, 2, c.ProtocolVersion)
	require.NotNil(t, c.AllocationPlan)
	m = recordPartialCapacity(t, m, c, r)
	require.EqualValues(t, len(m.Active.actions())+1, m.CapacityHeld.Cleanup.Ordinal)
	var e error
	m, e = m.Finish(m.Owner, c.Capacity.Request.Key)
	require.NoError(t, e)
	require.NoError(t, m.CheckClosedCapacity(c.Capacity.Request))
	head := m.Clone().CapacityHeld
	m, e = m.Takeover(m.Owner, "cache-abort-successor")
	require.NoError(t, e)
	for revision := uint64(1); revision <= HistoryLimit+1; revision++ {
		q := testRequest(m, revision, control.Grow)
		m = beginModel(t, m, q)
		m, e = m.RequestAbort(m.Owner, q.Key)
		require.NoError(t, e)
		m, e = m.Finish(m.Owner, q.Key)
		require.NoError(t, e)
	}
	require.Equal(t, head, m.CapacityHeld)
	m.History = []Record{}
	require.NoError(t, m.Validate())
	_, wire, e := encode(m, MaxEncodedBytes)
	require.NoError(t, e)
	decoded, e := decode(wire, m.VMUID, m.Incarnation)
	require.NoError(t, e)
	require.Equal(t, head, decoded.CapacityHeld)
	raw, e := json.Marshal(c)
	require.NoError(t, e)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &fields))
	fields["protocol_version"] = json.RawMessage("1")
	raw, e = json.Marshal(fields)
	require.NoError(t, e)
	var old budget.ReconciledAbortCommand
	require.Error(t, json.Unmarshal(raw, &old))
	fields["allocation_plan"] = json.RawMessage("null")
	raw, e = json.Marshal(fields)
	require.NoError(t, e)
	require.Error(t, json.Unmarshal(raw, &old))
}
