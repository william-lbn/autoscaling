//go:build linux && amd64

package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"math"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// 明确纯算式/协议夹具；不冒充完整Guest/Host资格或原pidfd正向生产采集。
func cacheQualificationArtifactUnit(t *testing.T) GuestQualificationArtifact {
	t.Helper()
	a := qualificationArtifactUnit(t)
	h := strings.Repeat("b", 64)
	abi, e := nativeBirthABIForPG(17)
	require.NoError(t, e)
	c := &GuestCacheAllocationSource{ProtocolVersion: 3, Scope: GuestCacheAllocationSourceScope, NativeBirth: NativeBirthRef{1, h, h}, NativePolicySHA256: h, NativeBinarySHA256: h, SplitPolicySHA256: h, SplitIntentSHA256: h, SplitCompletionSHA256: h, NormalSourceSHA256: a.OriginalSourceSHA256, PGmajor: 17, PGBootID: 9007199254740993, MappingGeneration: 9007199254740995, MinimumBuffers: 32, MaximumBuffers: 128, PrivateBaseFloorBytes: 64 << 20, ArrayHelperReserveBytes: 1 << 20, PrivateCgroupDevice: 3, PrivateCgroupInode: 101, ArraysCgroupDevice: 3, ArraysCgroupInode: 102, PrewarmEnvelope: PrewarmEnvelope{ProtocolVersion: 1}}
	for i, element := range abi.elementBytes {
		n := uint64(c.MaximumBuffers) * element
		c.Arrays[i] = GuestCacheArrayGeometry{control.Uint64(element), 4096, control.Uint64(n), control.Uint64((n + 4095) &^ uint64(4095)), 3, control.Uint64(201 + i)}
	}
	a.ProtocolVersion = 2
	a.Scope = GuestQualificationArtifactScopeV2
	a.CacheSource = c
	require.NoError(t, a.Validate())
	return a
}
func TestCacheQualificationArtifactOriginalSchemaAndLegacyIsolation(t *testing.T) {
	a := cacheQualificationArtifactUnit(t)
	raw, e := json.Marshal(a)
	require.NoError(t, e)
	var round GuestQualificationArtifact
	require.NoError(t, json.Unmarshal(raw, &round))
	require.Equal(t, a, round)
	require.EqualValues(t, 9007199254740993, round.CacheSource.PGBootID)
	require.EqualValues(t, 9007199254740995, round.CacheSource.MappingGeneration)
	old := qualificationArtifactUnit(t)
	oldRaw, e := json.Marshal(old)
	require.NoError(t, e)
	require.NotContains(t, string(oldRaw), "cache_source")
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(oldRaw, &fields))
	fields["cache_source"] = json.RawMessage("null")
	wire, e := json.Marshal(fields)
	require.NoError(t, e)
	require.Error(t, json.Unmarshal(wire, &round))
	for _, change := range []func(*GuestQualificationArtifact){
		func(a *GuestQualificationArtifact) { a.ProtocolVersion = 1 }, func(a *GuestQualificationArtifact) { a.CacheSource = nil },
		func(a *GuestQualificationArtifact) { a.CacheSource.NormalSourceSHA256 = strings.Repeat("c", 64) },
		func(a *GuestQualificationArtifact) {
			a.CacheSource.PrivateBaseFloorBytes = a.PrivateMemoryMaxBytes + (64 << 10)
		},
		func(a *GuestQualificationArtifact) {
			a.CacheSource.Arrays[1].BackingInode = a.CacheSource.Arrays[0].BackingInode
		},
		func(a *GuestQualificationArtifact) { a.CacheSource.Arrays[0].GranuleBytes = 2 << 20 },
		func(a *GuestQualificationArtifact) { a.CurrentLimits.HugePools[0].Pages = 1 },
		func(a *GuestQualificationArtifact) { a.CacheSource.Arrays[0].MaximumBytes++ },
		func(a *GuestQualificationArtifact) { a.CacheSource.PrewarmEnvelope = PrewarmEnvelope{} },
	} {
		b := cacheQualificationArtifactUnit(t)
		change(&b)
		require.Error(t, b.Validate())
	}
}
func TestCacheQualificationBudgetSharesActualSourceFormulaAndCountsOnce(t *testing.T) {
	a := cacheQualificationArtifactUnit(t)
	b, e := a.CacheNormalBudget(64, 32<<20)
	require.NoError(t, e)
	require.EqualValues(t, 96<<20, b.PrivateMemoryMaxBytes)
	arrays := uint64(a.CacheSource.ArrayHelperReserveBytes)
	for _, g := range a.CacheSource.Arrays {
		arrays += (64*uint64(g.ElementBytes) + 4095) &^ uint64(4095)
	}
	arrays = (arrays + (64 << 10) - 1) &^ uint64((64<<10)-1)
	require.EqualValues(t, arrays, b.ArraysMemoryMaxBytes)
	need := uint64(b.PrivateMemoryMaxBytes) + arrays + uint64(b.ForceUpperBytes) + uint64(b.CounterGapBytes)
	require.EqualValues(t, (need+(64<<10)-1)&^uint64((64<<10)-1), b.NormalMemoryMaxBytes)
	require.Equal(t, a.Outside.TotalBytes, b.OutsideUpperBytes)
	low, e := a.CacheNormalBudget(32, 0)
	require.NoError(t, e)
	require.Less(t, low.NormalMemoryMaxBytes, b.NormalMemoryMaxBytes)
	require.Equal(t, low.ForceUpperBytes, b.ForceUpperBytes)
	require.Equal(t, low.CounterGapBytes, b.CounterGapBytes)
	require.Equal(t, low.OutsideUpperBytes, b.OutsideUpperBytes)
	for _, v := range []struct {
		buffers uint32
		lfc     control.Uint64
	}{{31, 0}, {129, 0}, {64, 1}, {64, math.MaxUint64}} {
		_, e = a.CacheNormalBudget(v.buffers, v.lfc)
		require.Error(t, e)
	}
	// 原组件的8个未赋权边界继续保留，预算算式没有修改任何原physical事实。
	var terms normalInflightSourceTerms
	require.NoError(t, json.Unmarshal(a.InflightTerms, &terms))
	require.False(t, terms.NormalDecreaseAuthorized)
	require.False(t, terms.AllSourcesClosed)
	require.Len(t, terms.MissingSources, 8)
}
func TestCacheQualificationAuthorityReaderNeverRepairsUnknown(t *testing.T) {
	s, original := arrayAuthorityWALFixture(t)
	b := new(arrayGuardBinding)
	_, e := b.journal.applyLocked(context.Background(), s, original, "authorize", arrayAuthorityDiskIO())
	require.NoError(t, e)
	before := arrayAuthorityBytes(t, s, original.Command)
	require.NoError(t, cacheQualificationArrayAuthoritiesLocked(s, b))
	require.ErrorIs(t, cacheQualificationArrayAuthoritiesLocked(s, new(arrayGuardBinding)), ErrUnknown)
	require.Equal(t, before, arrayAuthorityBytes(t, s, original.Command))
	// 同原文替换inode不能继承原durable见证；普通只读函数不清该unknown。
	name := arrayAuthorityName(arrayAuthorityKey(original.Command), "complete")
	path := filepath.Join(s.dir.Name(), name)
	require.NoError(t, os.WriteFile(path+".replacement", []byte(before[name]), 0600))
	require.NoError(t, os.Rename(path+".replacement", path))
	require.ErrorIs(t, cacheQualificationArrayAuthoritiesLocked(s, b), ErrUnknown)
	require.Equal(t, before, arrayAuthorityBytes(t, s, original.Command))
	_, e = (&Guard{}).cacheQualificationSourceLocked(context.Background(), nil, nil, normalSplitInputs{policy: NormalSplitTopologyPolicy{ProtocolVersion: 5}}, NormalSplitTopologyResult{}, strings.Repeat("a", 64))
	require.True(t, errors.Is(e, ErrUnknown))
}

// 原可核验算式fixture供跨包生产builder测试使用，明确不是现场资格。
func TestCacheQualificationIssuerFixture(t *testing.T) {
	a := cacheQualificationArtifactUnit(t)
	// 明确32GiB纯U配置，给跨包算式/协议测试足额空间，不是现场测量值。
	a.MinimumVMBytes = 32 << 30
	a.MaximumVMBytes = 32 << 30
	a.ObservedGuestMemTotalBytes = 31 << 30
	a.CurrentLimits.MemoryMaxBytes = 8 << 30
	var facts normalInflightSourceFacts
	var terms normalInflightSourceTerms
	require.NoError(t, json.Unmarshal(a.CurrentFacts, &facts))
	require.NoError(t, json.Unmarshal(a.InflightTerms, &terms))
	plan, e := normalInflightPlanCPUFixed(facts, normalInflightPlanningInput{uint64(a.MaximumVMBytes), uint64(a.PrivateMemoryMaxBytes + a.ArraysMemoryMaxBytes), uint64(a.CurrentLimits.SystemMemoryMaxBytes)}, facts.Build, uint64(a.MaximumVCPUs))
	require.NoError(t, e)
	a.Outside, e = qualificationOutside(uint64(a.CurrentLimits.SystemMemoryMaxBytes), plan, terms)
	require.NoError(t, e)
	a.MinimumNormalBytes = control.Uint64(plan.ConditionalNormalTargetBytes)
	a.CurrentLimits.OutsideUpperBytes = a.Outside.TotalBytes
	require.NoError(t, a.Validate())
	if path := os.Getenv("NEON_DSGA_CACHE_ISSUER_UNIT_FIXTURE_OUTPUT"); path != "" {
		raw, e := json.MarshalIndent(a, "", "  ")
		require.NoError(t, e)
		require.NoError(t, os.WriteFile(path, append(raw, '\n'), 0600))
	}
}
