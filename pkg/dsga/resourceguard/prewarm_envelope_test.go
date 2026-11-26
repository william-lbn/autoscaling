package resourceguard

import (
	"bytes"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func TestNativePrewarmComparableWireAndSource(t *testing.T) {
	for _, p := range []PrewarmEnvelope{{ProtocolVersion: 1}, {ProtocolVersion: 1, Enabled: true, PGPrivateReserveBytes: 1 << 20, ComputeOutsideReserveBytes: 4 << 20, MetadataDecodedMaxBytes: 1 << 20, MetadataEncodedMaxBytes: 1 << 20, DecompressWindowMaxBytes: 1 << 20, WorkersMax: 1, BatchPagesMax: 1, RequestsPerSecondMax: 1, TaskPagesMax: 2, TaskLifetimeMSMax: 1000}} {
		wire, e := p.Wire()
		require.NoError(t, e)
		decoded, e := ParsePrewarmEnvelopeWire(wire)
		require.NoError(t, e)
		require.Equal(t, p, decoded)
		r := PrewarmSourceReference{strings.Repeat("ab", 32), strings.Repeat("cd", 32), strings.Repeat("ef", 32), physicalDigest([]byte(wire))}
		ref, e := r.Wire()
		require.NoError(t, e)
		require.Len(t, ref, 262)
		copy, e := ParsePrewarmSourceReferenceWire(ref)
		require.NoError(t, e)
		require.Equal(t, r, copy)
		require.NoError(t, r.MatchesEnvelope(p))
		r.EnvelopeWireSHA256 = strings.Repeat("12", 32)
		require.Error(t, r.MatchesEnvelope(p))
		for _, bad := range []string{wire + ":0", strings.Replace(wire, ":0", ":00", 1), " " + wire, strings.Replace(wire, "v1:", "v1:+", 1)} {
			if bad != wire {
				_, e := ParsePrewarmEnvelopeWire(bad)
				require.Error(t, e)
			}
		}
		raw, e := json.Marshal(p)
		require.NoError(t, e)
		var next PrewarmEnvelope
		require.NoError(t, json.Unmarshal(raw, &next))
		require.Equal(t, p, next)
	}
	require.Error(t, (PrewarmEnvelope{}).Validate())
	require.Error(t, (PrewarmEnvelope{ProtocolVersion: 1, PGPrivateReserveBytes: 1}).Validate())
	_, e := ParsePrewarmEnvelopeWire("v1:2:0:0:0:0:0:0:0:0:0:0")
	require.Error(t, e)
}
func TestNativePrewarmPolicy2NormalKeepsOriginalBirthWire(t *testing.T) {
	p := nativeBirthPolicy{ProtocolVersion: 2, Scope: nativeBirthPolicyScopeV2, RuntimeDocumentSHA256: strings.Repeat("ab", 32), ResourceSourceSHA256: strings.Repeat("cd", 32), BuildManifestSHA256: strings.Repeat("ef", 32), PGmajor: 17, MaxBuffers: 128, StartupBuffers: 32, PageBytes: 4096, ElementBytes: [4]uint64{64, 8192, 16, 20}, PrewarmEnvelope: PrewarmEnvelope{ProtocolVersion: 1}, CacheAllocationProtocolVersion: 3}
	require.NoError(t, p.validate())
	raw, e := json.Marshal(p)
	require.NoError(t, e)
	require.True(t, bytes.Contains(raw, []byte("prewarm_envelope")))
	require.False(t, bytes.Contains(raw, []byte("array_provider")))
	settings, e := NativePolicyLaunchSettingsFromPolicyJSON(raw)
	require.NoError(t, e)
	require.Len(t, settings.Environment, 3)
	require.Contains(t, settings.Environment, CacheAllocationControlEnvironment+"=enabled-v1")
	require.NoError(t, settings.PrewarmSource.MatchesEnvelope(p.PrewarmEnvelope))
	require.Equal(t, physicalDigest(raw), settings.PrewarmSource.NativePolicySHA256)
	b := nativeBirthSourceBinding{Policy: p, PolicySHA256: physicalDigest(raw), BinarySHA256: strings.Repeat("12", 32)}
	expected, e := b.expected(strings.Repeat("34", 32), 4<<30)
	require.NoError(t, e)
	require.EqualValues(t, 1, expected.wireVersion())
	require.Equal(t, "", expected.ArrayProvider)
	legacy := p
	legacy.ProtocolVersion = 1
	legacy.Scope = nativeBirthPolicyScope
	legacy.PrewarmEnvelope = PrewarmEnvelope{}
	legacy.CacheAllocationProtocolVersion = 0
	require.NoError(t, legacy.validate())
	old, e := json.Marshal(legacy)
	require.NoError(t, e)
	require.False(t, bytes.Contains(old, []byte("prewarm_envelope")))
	require.False(t, bytes.Contains(old, []byte("cache_allocation_protocol_version")))
	legacy.PrewarmEnvelope = PrewarmEnvelope{ProtocolVersion: 1}
	require.Error(t, legacy.validate())
	for _, field := range []string{`"prewarm_envelope":null`, `"cache_allocation_protocol_version":2`} {
		candidate := append(append([]byte(nil), old[:len(old)-1]...), []byte(","+field+"}")...)
		var next nativeBirthPolicy
		require.Error(t, json.Unmarshal(candidate, &next))
	}
}
