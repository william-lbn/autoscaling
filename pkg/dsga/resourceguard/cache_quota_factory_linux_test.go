//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func cacheQuotaProtocolFixture(t *testing.T) NormalQuotaEnvelope {
	_, _, c := fixtureGuard(t)
	v := normalQuotaProtocolFixture(t, c)
	snapshot := v.PGFence.Observed
	q := v.PGRequest
	q.ExpectedCapacityGeneration = snapshot.CapacityGeneration
	q.TargetBuffers = snapshot.HighBuffers
	q.Key.OperationID.Low++
	v.ProtocolVersion = 3
	v.Phase = "cache-reserve-peak"
	v.PGRequest = q
	v.PGResponse = nil
	v.PGFence.Observed = snapshot
	l := control.LFCAllocationRequest{ProtocolVersion: 1, Key: q.Key, StepOrdinal: 1,
		ExpectedCapacityGeneration: snapshot.CapacityGeneration, ExpectedLFCGeneration: 0, ExpectedLFCSequence: 0,
		FromLimitBytes: 0, ToLimitBytes: 32 << 20, AllocationPlanSHA256: strings.Repeat("ab", 32), BudgetCommitmentID: q.BudgetCommitmentID, DeadlineUnixMillis: 9007199254740993}
	state := control.LFCAllocationResponse{ProtocolVersion: 1, Disposition: "observed", Phase: "bootstrap_closed", ContextFormat: "postgres_jsonb_out_ascii_v1",
		Observed: control.LFCAllocationObservation{PGBootID: q.Key.Instance.PGBootID, CapacityGeneration: snapshot.CapacityGeneration,
			IssuerFloorEpoch: q.Key.IssuerEpoch, MaxBytes: 64 << 20, ChunkBytes: 1 << 20, Controlled: true, DescriptorTrackingComplete: true, SynchronousTrackingComplete: true}}
	provider := control.ProviderCostResponse{ProtocolVersion: 1, Supported: true, ProviderCostAPIVersion: 1, Observed: &snapshot,
		Cost: &control.ProviderCost{MinimumBuffers: 16, NormalMainAndArraysUpperBytes: 1 << 20}}
	for _, a := range snapshot.Arrays {
		provider.Cost.Arrays = append(provider.Cost.Arrays, control.RegionProviderFact{Array: a.Array, Provider: "normal", GranuleBytes: 4096})
		provider.Cost.NormalMainAndArraysUpperBytes += a.CommittedUpperBytes
	}
	v.CacheQuota = &NormalCacheQuotaContext{ProtocolVersion: 3, LFCRequest: l, LFCObserved: state, Provider: provider}
	require.NoError(t, v.Validate())
	return v
}
func TestPANProtocolFullOriginalContextAndLegacyIsolation(t *testing.T) {
	v := cacheQuotaProtocolFixture(t)
	raw, e := json.Marshal(v)
	require.NoError(t, e)
	var decoded NormalQuotaEnvelope
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, v, decoded)
	for name, mutate := range map[string]func(*NormalQuotaEnvelope){
		"old-version":            func(v *NormalQuotaEnvelope) { v.ProtocolVersion = 2 },
		"wrong-native-key":       func(v *NormalQuotaEnvelope) { v.CacheQuota.LFCRequest.Key.OperationID.Low++ },
		"missing-provider":       func(v *NormalQuotaEnvelope) { v.CacheQuota.Provider.Supported = false },
		"stale-capacity":         func(v *NormalQuotaEnvelope) { v.CacheQuota.LFCObserved.Observed.CapacityGeneration++ },
		"wrong-whole-pool-stage": func(v *NormalQuotaEnvelope) { v.CacheQuota.GuestPagePoolStageSHA256 = "unknown" },
	} {
		t.Run(name, func(t *testing.T) { copy := cloneNormalQuota(v); mutate(&copy); require.Error(t, copy.Validate()) })
	}
	_, _, command := fixtureGuard(t)
	legacy := normalQuotaProtocolFixture(t, command)
	old, e := json.Marshal(legacy)
	require.NoError(t, e)
	require.NotContains(t, string(old), "cache_quota")
	var object map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(old, &object))
	object["cache_quota"] = json.RawMessage(`null`)
	extra, e := json.Marshal(object)
	require.NoError(t, e)
	require.Error(t, json.Unmarshal(extra, &decoded))
	require.False(t, normalQuotaProfileSupports(1, 1, v))
	require.True(t, normalQuotaProfileSupports(3, 1, v))
}
func TestPANPrivateFactoryUsesOriginalP0AndOnlyLFCData(t *testing.T) {
	v := cacheQuotaProtocolFixture(t)
	f := newQuotaFixture(t)
	p := f.f.in.policy
	p.ProtocolVersion = 5
	p.MemoryOriginProtocolVersion = 2
	p.PhysicalProfileID = NormalSplitMetadataV1PhysicalKernelProfileID
	p.PrivateBaseFloorBytes = 64 << 20
	require.NoError(t, p.validate())
	target, original, e := normalCacheQuotaPrivateTarget(v, p, f.k.snapshot)
	require.NoError(t, e)
	require.Equal(t, f.k.snapshot.Private.MemoryMaxBytes, target, "peak preserves original private cap")
	require.Equal(t, p.PrivateBaseFloorBytes, original.PrivateBaseFloorBytes)
	v.Phase = "cache-settle-exact"
	lfc := v.CacheQuota.LFCRequest
	digest, e := lfc.ContextSHA256()
	require.NoError(t, e)
	v.CacheQuota.LFCObserved.Disposition = "applied"
	v.CacheQuota.LFCObserved.Phase = "applied"
	v.CacheQuota.LFCObserved.Original = &lfc
	v.CacheQuota.LFCObserved.Requested = &lfc
	v.CacheQuota.LFCObserved.OriginalContextSHA256 = &digest
	v.CacheQuota.LFCObserved.RequestedContextSHA256 = &digest
	v.CacheQuota.LFCObserved.Observed.SharedLimitBytes = lfc.ToLimitBytes
	v.CacheQuota.LFCObserved.Observed.OriginalCurrent = true
	require.NoError(t, v.Validate())
	target, _, e = normalCacheQuotaPrivateTarget(v, p, f.k.snapshot)
	require.NoError(t, e)
	require.EqualValues(t, 96<<20, target, "P0 and static PG reserve are counted once; SB stays in A/main")
	p.ProtocolVersion = 4
	p.PrivateBaseFloorBytes = 0
	_, _, e = normalCacheQuotaPrivateTarget(v, p, f.k.snapshot)
	require.Error(t, e, "old profile cannot opt into dynamic P")
}
func TestPANUnpreparedProductionSourceCannotWrite(t *testing.T) {
	v := cacheQuotaProtocolFixture(t)
	f := newQuotaFixture(t)
	_, e := f.f.g.ApplyNormalQuota(context.Background(), v)
	require.ErrorIs(t, e, ErrUnknown)
	require.Empty(t, f.k.quotaWrites)
}
