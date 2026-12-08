package policy

import (
	"testing"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
)

func cacheConfigFixture() CacheConfig {
	return CacheConfig{
		Targets: []CacheTarget{{"cold", 256, 0}, {"shared", 1024, 8 << 20}, {"file", 512, 32 << 20}, {"both", 2048, 64 << 20}},
		Edges: []CacheEdge{
			{"cold", "shared"}, {"shared", "cold"}, {"cold", "file"}, {"file", "cold"},
			{"cold", "both"}, {"both", "cold"}, {"file", "both"}, {"both", "file"},
		},
		SampleIntervalSeconds: 2, MaximumSampleGapSeconds: 10, GrowWindowSeconds: 4, ShrinkWindowSeconds: 8,
		CooldownSeconds: 6, UseLimitPermille: 800, NormalGuardPermille: 900,
	}
}

func cacheSampleFixture(c CacheConfig, i int, at time.Time) CacheSample {
	return CacheSample{
		At: at, Instance: control.Instance{VMUID: "pilot-vm", ComputeInstanceID: "pilot-compute", PGBootID: 17},
		CapacityGeneration: 1, LFCGeneration: 1, Current: c.Targets[i],
		NormalCurrent: 32 << 20, NormalMax: 256 << 20, AdmissionOpen: true, WorkIdle: false,
	}
}

func TestCachePolicySelectsTwoDemandDimensions(t *testing.T) {
	const mib = 1 << 20
	base := time.Unix(1700000000, 0)
	for _, tc := range []struct {
		name         string
		shared, miss control.Uint64
		want         string
	}{
		{"shared_buffer_pressure", 6 * mib, 2 * mib, "shared"},
		{"file_cache_pressure", 3 * mib, 18 * mib, "file"},
		{"both_pressures", 7 * mib, 18 * mib, "both"},
		{"no_qualified_target", 40 * mib, 18 * mib, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			config := cacheConfigFixture()
			engine, err := NewCache(config)
			require.NoError(t, err)
			config.Targets[1].ID = "caller-modified"
			sample := cacheSampleFixture(config, 0, base)
			sample.SharedDemandBytes, sample.MissedSharedWorkBytes = tc.shared, tc.miss
			for _, seconds := range []time.Duration{0, 2, 4} {
				sample.At = base.Add(seconds * time.Second)
				got, ok, err := engine.Evaluate(sample.At, sample)
				require.NoError(t, err)
				if seconds < 4 || tc.want == "" {
					require.False(t, ok)
				} else {
					require.True(t, ok)
					require.Equal(t, CacheEdge{From: "cold", To: tc.want}, got)
				}
			}
		})
	}
}

func TestCachePolicyRequiresFreshIdentityPressureAndIdleWindow(t *testing.T) {
	config := cacheConfigFixture()
	engine, err := NewCache(config)
	require.NoError(t, err)
	base := time.Unix(1700000000, 0)
	sample := cacheSampleFixture(config, 0, base)
	sample.SharedDemandBytes, sample.MissedSharedWorkBytes = 3<<20, 18<<20
	observe := func(seconds int, expected bool) {
		sample.At = base.Add(time.Duration(seconds) * time.Second)
		_, active, err := engine.Evaluate(sample.At, sample)
		require.NoError(t, err)
		require.Equal(t, expected, active, "second %d", seconds)
	}
	sample.NormalCurrent = sample.NormalMax
	observe(0, false)
	observe(4, false)
	sample.NormalCurrent = 20 << 20
	observe(6, false)
	sample.CapacityGeneration++
	observe(8, false)
	observe(10, false)
	observe(12, true)
	_, _, err = engine.Evaluate(sample.At, sample)
	require.Error(t, err)
	engine.Accepted(sample.At)
	sample.Current = config.Targets[2]
	sample.SharedDemandBytes, sample.MissedSharedWorkBytes = 1<<20, 0
	sample.AdmissionOpen = false
	observe(14, false)
	sample.AdmissionOpen = true
	observe(16, false)
	sample.WorkIdle = true
	observe(18, false)
	sample.LFCGeneration++
	observe(20, false)
	observe(24, false)
	observe(28, true)
}

func TestCachePolicyRejectsUnimplementedCacheOnlyEdges(t *testing.T) {
	config := cacheConfigFixture()
	config.Targets[1].SharedBuffers = config.Targets[0].SharedBuffers
	require.Error(t, config.Validate())
	config = cacheConfigFixture()
	config.Edges = config.Edges[:len(config.Edges)-1]
	require.Error(t, config.Validate())
}
