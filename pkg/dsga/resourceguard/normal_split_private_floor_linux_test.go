//go:build linux

package resourceguard

import (
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestCachePolicy5RequiresOriginalExplicitPrivateFloor(t *testing.T) {
	ref, e := LookupPhysicalKernelBuild(NormalSplitMetadataV1PhysicalKernelProfileID)
	require.NoError(t, e)
	p := newSplitFixture(t).in.policy
	p.ProtocolVersion = 5
	p.MemoryOriginProtocolVersion = 2
	p.PhysicalProfileID = ref.ProfileID
	p.PrivateBaseFloorBytes = 64 << 20
	require.NoError(t, p.validate())
	raw, e := json.Marshal(p)
	require.NoError(t, e)
	var decoded NormalSplitTopologyPolicy
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, p, decoded)
	// 初始拓扑仍精确Pinitial。floor不是允许出生时任意配置P的开关。
	f := newQuotaFixture(t)
	s := cloneSplit(f.k.snapshot)
	s.Private.MemoryMaxBytes = p.PrivateMemoryMaxBytes
	s.Private.PidsMaxTasks = p.PrivatePidsMaxTasks
	require.NoError(t, splitPlaced(p, s))
	s.Private.MemoryMaxBytes = p.PrivateBaseFloorBytes
	require.Error(t, splitPlaced(p, s))
	for _, floor := range []control.Uint64{0, 1, p.PrivateMemoryMaxBytes + (64 << 10)} {
		changed := p
		changed.PrivateBaseFloorBytes = floor
		require.Error(t, changed.validate())
	}
	var object map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &object))
	delete(object, "private_base_floor_bytes")
	missing, e := json.Marshal(object)
	require.NoError(t, e)
	require.Error(t, json.Unmarshal(missing, &decoded))
}

func TestCachePolicy5PreservesLegacyFixedPAndWire(t *testing.T) {
	p := newSplitFixture(t).in.policy
	raw, e := json.Marshal(p)
	require.NoError(t, e)
	require.NotContains(t, string(raw), "private_base_floor_bytes")
	var decoded NormalSplitTopologyPolicy
	require.NoError(t, json.Unmarshal(raw, &decoded))
	again, e := json.Marshal(decoded)
	require.NoError(t, e)
	require.Equal(t, raw, again)
	var object map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &object))
	object["private_base_floor_bytes"] = json.RawMessage(`"0"`)
	legacy, e := json.Marshal(object)
	require.NoError(t, e)
	require.Error(t, json.Unmarshal(legacy, &decoded), "legacy explicit zero cannot silently opt in")
	p.PrivateBaseFloorBytes = 64 << 20
	require.Error(t, p.validate())
}
