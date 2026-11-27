package qualificationissuer

import (
	"encoding/json"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
	"os"
	"strings"
	"testing"
)

// 原resourceguard类型/算式生成的纯U原文；不会访问Root/Host或发布真实资格。
func normalAllocationSourceFixture(t *testing.T) (resourceguard.GuestQualificationArtifact, budget.QualificationSource, budget.PlatformQualification, []NormalAllocationIntent, []NormalAllocationEdge) {
	t.Helper()
	raw, e := os.ReadFile("testdata/cache-source-artifact-v2-unit.json")
	require.NoError(t, e)
	var a resourceguard.GuestQualificationArtifact
	require.NoError(t, json.Unmarshal(raw, &a))
	source := budget.QualificationSource{Claim: budget.ObjectRef{Name: "unit-cache-base", UID: "unit-cache-base-uid"}, SHA256: strings.Repeat("d", 64)}
	target := budget.QualifiedTarget{VMMemoryBytes: a.MaximumVMBytes, GuestUsableMemoryBytes: a.ObservedGuestMemTotalBytes, Limits: a.CurrentLimits,
		SystemOutsidePGBytes: a.Outside.SystemBytes + a.Outside.KernelAndInitialRootBytes, TransitionBytes: a.Outside.ConditionalOccupiedBytes + a.Outside.CPUStockPaidBytes,
		SafetyBytes: a.Outside.CompactionFreeReserveBytes + a.Outside.PCPFreeReserveBytes + a.Outside.WatermarkFreeReserveBytes}
	base := budget.PlatformQualification{ProtocolVersion: 1, Identity: a.Identity, Incarnation: a.Incarnation, ReportID: "unit-not-platform-qualification", RootBootstrapSHA256: a.RootBootstrapSHA256,
		RunnerBirth: budget.ObjectRef{Name: "unit-runner-birth", UID: "unit-runner-birth-uid"}, RunnerIdentitySHA256: strings.Repeat("e", 64), RunnerPodName: "unit-runner", RunnerPodUID: "unit-runner-uid", NodeName: "unit-node", NodeUID: "unit-node-uid", HoldUntilExplicitSettlement: true, Targets: []budget.QualifiedTarget{target}}
	require.NoError(t, base.Validate())
	intents := []NormalAllocationIntent{{"cold", a.MaximumVMBytes, a.CacheSource.MinimumBuffers, 0}, {"warm", a.MaximumVMBytes, 64, 32 << 20}, {"sb", a.MaximumVMBytes, 128, 16 << 20}}
	edges := []NormalAllocationEdge{{"cold", "warm"}, {"warm", "cold"}, {"warm", "sb"}}
	return a, source, base, intents, edges
}
func TestNormalAllocationSourceFactoryDerivesCompleteBudgetFromOriginalArtifact(t *testing.T) {
	a, source, base, intents, edges := normalAllocationSourceFixture(t)
	q, e := BuildNormalAllocationQualification(a, source, base, intents, edges)
	require.NoError(t, e)
	require.EqualValues(t, 3, q.ProtocolVersion)
	require.Equal(t, source, q.Base)
	require.Equal(t, base.Targets[0].Limits.MemoryMaxBytes, q.Targets[0].Limits.MemoryMaxBytes, "cold bootstrap must retain full parent N")
	for i, intent := range intents {
		quote, e := a.CacheNormalBudget(intent.Buffers, intent.LFCLimitBytes)
		require.NoError(t, e)
		target := q.Targets[i]
		require.Equal(t, quote.PrivateMemoryMaxBytes, target.NormalPartition.PrivateMemoryMaxBytes)
		require.Equal(t, quote.ArraysMemoryMaxBytes, target.ArrayNormalUpperBytes)
		require.Equal(t, quote.ForceUpperBytes, target.NormalPartition.ForceUpperBytes)
		require.Equal(t, quote.CounterGapBytes, target.NormalPartition.CounterGapBytes)
		require.Equal(t, a.CacheSource.NormalSourceSHA256, target.NormalPartition.SourceSHA256)
		require.Zero(t, target.NoncachePrivateUpperBytes)
		require.Zero(t, target.CacheNormalUpperBytes)
		require.Equal(t, a.CurrentLimits.OutsideUpperBytes, target.Limits.OutsideUpperBytes)
	}
	require.Less(t, q.Targets[1].Limits.MemoryMaxBytes, q.Targets[0].Limits.MemoryMaxBytes)
	for _, edge := range q.Transitions {
		require.Equal(t, base.Targets[0].Limits, edge.PeakLimits)
	}
	require.NoError(t, MatchNormalAllocationQualification(a, q, base))
	raw, e := json.Marshal(q)
	require.NoError(t, e)
	var decoded budget.AllocationQualification
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, q, decoded)
	for _, change := range []func(*budget.AllocationQualification){func(q *budget.AllocationQualification) { q.ReportID = "different" }, func(q *budget.AllocationQualification) {
		q.Targets[1].NormalPartition.SourceSHA256 = strings.Repeat("f", 64)
	}, func(q *budget.AllocationQualification) {
		q.Targets[1].ArrayNormalUpperBytes += 64 << 10
		q.Targets[1].Limits.MemoryMaxBytes += 64 << 10
	}, func(q *budget.AllocationQualification) { q.Targets[1].NormalPartition.CounterGapBytes++ }} {
		var changed budget.AllocationQualification
		require.NoError(t, json.Unmarshal(raw, &changed))
		change(&changed)
		require.Error(t, MatchNormalAllocationQualification(a, changed, base))
	}
	_, e = BuildNormalAllocationQualification(a, source, base, intents[1:], []NormalAllocationEdge{{"warm", "sb"}})
	require.Error(t, e, "cannot omit cold first-source responsibility")
	bad := append([]NormalAllocationIntent(nil), intents...)
	bad[1].Buffers = bad[0].Buffers
	_, e = BuildNormalAllocationQualification(a, source, base, bad, edges)
	require.Error(t, e, "cache-only transition not yet executable")
	a.ProtocolVersion = 1
	_, e = BuildNormalAllocationQualification(a, source, base, intents, edges)
	require.Error(t, e)
}
func TestNormalAllocationIssuerExactVersionGate(t *testing.T) {
	a, source, base, intents, edges := normalAllocationSourceFixture(t)
	q, e := BuildNormalAllocationQualification(a, source, base, intents, edges)
	require.NoError(t, e)
	v := resourceguard.View{NormalQuotaProtocolVersion: 3, GuestQualification: &a}
	r := Report{ProtocolVersion: 2, GuestArtifactSHA256: strings.Repeat("a", 64)}
	require.NoError(t, qualificationNormalProtocolMatches(r, v))
	r.ProtocolVersion = 3
	r.Qualification = base
	r.AllocationQualification = &q
	require.NoError(t, qualificationNormalProtocolMatches(r, v))
	v.NormalQuotaProtocolVersion = 1
	require.Error(t, qualificationNormalProtocolMatches(r, v))
	v.NormalQuotaProtocolVersion = 3
	r.AllocationQualification.ProtocolVersion = 2
	require.Error(t, qualificationNormalProtocolMatches(r, v))
}
func TestNormalAllocationCollectorConfigurationPreservesLegacyAndRejectsBudgetInput(t *testing.T) {
	_, source, _, intents, edges := normalAllocationSourceFixture(t)
	c := collectorConfigUnit(t)
	c.ProtocolVersion = 2
	c.CacheAllocationBase = &source
	c.CacheTargets = intents
	c.CacheTransitions = edges
	c.Targets = []QualifiedIntent{{VMMemoryBytes: intents[0].VMMemoryBytes}}
	require.NoError(t, c.Validate())
	raw, e := json.Marshal(c)
	require.NoError(t, e)
	var round CollectorConfig
	require.NoError(t, json.Unmarshal(raw, &round))
	c.Targets[0].NormalMemoryMaxBytes = 64 << 20
	require.Error(t, c.Validate())
	old := collectorConfigUnit(t)
	raw, e = json.Marshal(old)
	require.NoError(t, e)
	require.NotContains(t, string(raw), "cache_targets")
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &fields))
	fields["cache_targets"] = json.RawMessage("null")
	raw, e = json.Marshal(fields)
	require.NoError(t, e)
	require.Error(t, json.Unmarshal(raw, &round))
	c.Targets[0].NormalMemoryMaxBytes = 0
	raw, e = json.Marshal(c)
	require.NoError(t, e)
	var nested map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &nested))
	nested["cache_targets"] = json.RawMessage(`[{"id":"cold","vm_memory_bytes":"34359738368","buffers":32,"lfc_limit_bytes":"0","normal_memory_max_bytes":"1"}]`)
	raw, e = json.Marshal(nested)
	require.NoError(t, e)
	require.Error(t, json.Unmarshal(raw, &round))
	var none *Collector
	_, e = none.CollectNormalAllocation(nil, source, intents, edges)
	require.Error(t, e)
}
