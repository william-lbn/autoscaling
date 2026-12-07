package admissionexec

import (
	"context"
	"encoding/json"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
)

// 复用 r04 的原观察/领域夹具；本组不声明 Root/PG/Runner 网络认证或物理效果。
func TestCacheAbortExecutionFactoryRetainsOriginalPaidParentAndFreezesInputs(t *testing.T) {
	m, facts := abortBeforePGFixture(t)
	facts.RootView.CacheCancellationProtocolVersion = resourceguard.CacheCancellationProtocolVersion
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, facts)
	require.NoError(t, err)
	before := abortBeforePGCapacityFixture(t, o)
	c, err := cacheAbortBeforePGCommand(o, before)
	require.NoError(t, err)
	require.NoError(t, c.ValidateFor(m.Owner.Epoch))
	require.Equal(t, resourceguard.CacheCancelBeforePGRetainParentPhase, c.CacheBeforePG.Root.Phase)
	require.Equal(t, *o.RetainedRootAggregate.Held, *c.CacheBeforePG.Root.CacheQuota.CancelPeak)
	require.Equal(t, o.ModelSequence, c.CacheBeforePG.ModelSequence)
	require.Equal(t, o.ModelSHA256, c.CacheBeforePG.ModelSHA256)
	require.Equal(t, o.PreparedSHA256, c.PreparedSHA256)
	require.Equal(t, o.Facts.LFC, c.CacheBeforePG.Root.CacheQuota.LFCObserved)
	require.Nil(t, c.Admission)
	require.Nil(t, c.CacheBeforePG.Root.PGResponse, "never fabricate an undispatched PG commit")
	require.Equal(t, before.Buffers, c.Capacity.Buffers)
	require.Equal(t, before.PGAggregate.UpperBytes, c.Capacity.PGAggregate.UpperBytes)
	require.Equal(t, before.VMMemoryBytes, c.Capacity.VMMemoryBytes)
	require.Equal(t, before.HostClaim, c.Capacity.HostClaim)
	require.Equal(t, before.OutsideClaim, c.Capacity.OutsideClaim)
	raw, err := json.Marshal(c)
	require.NoError(t, err)
	o.Plan.Transition.From.LFCLimitBytes++
	o.Facts.Provider.Observed.CapacityGeneration++
	o.RetainedRootAggregate.Held.OutsideUpperBytes++
	after, err := json.Marshal(c)
	require.NoError(t, err)
	require.Equal(t, raw, after, "accepted original command owns all nested state")
}

func TestCacheAbortExecutionCannotBorrowAnotherBudgetOrInventCompletion(t *testing.T) {
	m, facts := abortBeforePGFixture(t)
	facts.RootView.CacheCancellationProtocolVersion = resourceguard.CacheCancellationProtocolVersion
	o, err := m.ObservePlan2AbortBeforePG(m.Owner, facts)
	require.NoError(t, err)
	before := abortBeforePGCapacityFixture(t, o)
	for _, mode := range []string{"other-paid-prepare", "other-root", "target-as-old-prefix"} {
		t.Run(mode, func(t *testing.T) {
			c := before
			switch mode {
			case "other-paid-prepare":
				c.VM.PreparedSHA256 = c.RootSHA256
			case "other-root":
				c.RootSHA256 = o.ModelSHA256
			case "target-as-old-prefix":
				c.Buffers = c.Request.TargetBuffers
			}
			_, err := cacheAbortBeforePGCommand(o, c)
			require.Error(t, err)
		})
	}
	var zero journal.Plan2AbortBeforePGObservation
	_, err = cacheAbortBeforePGCommand(zero, before)
	require.Error(t, err)
}

func TestCacheAbortExecutionNeverReusesAdmissionReplayOrSelection(t *testing.T) {
	// Nil production readers/store make any accidental domain call fail the test;
	// these rejection paths must return before a new Cleanup or network action.
	e := &Executor{}
	for _, selected := range []bool{false, true} {
		t.Run(map[bool]string{false: "old-admission-replay", true: "new-opening-selection"}[selected], func(t *testing.T) {
			m, _ := abortBeforePGFixture(t)
			key := m.Active.Request.Key
			var replay = &key
			if selected {
				replay = nil
			}
			handled, progress, err := e.advanceCacheAbortBeforePG(context.Background(), &journal.Snapshot{}, budget.Prepared{}, "", replay, selected)
			require.True(t, handled)
			require.Equal(t, pgexec.AwaitingFact, progress)
			require.Error(t, err)
		})
	}
	_, err := e.readCacheAbortBeforePG(context.Background(), nil, budget.Prepared{}, budget.ReconciledAbortCommand{}, journal.Step{}, true)
	require.Error(t, err, "missing production domains cannot synthesize a receipt")
}
