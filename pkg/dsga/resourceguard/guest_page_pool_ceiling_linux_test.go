//go:build linux

package resourceguard

import (
	"encoding/json"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGuestHugeSourceCeilingDoesNotChangeBoot(t *testing.T) {
	d := guestPagePoolRuntimeFixture(t)
	s, err := d.Source()
	require.NoError(t, err)
	s.ProtocolVersion = 2
	s.HugePoolCeiling = slices.Clone(s.Limits.HugePools)
	s.HugePoolCeiling[0].Pages += 5
	d.SourceJSON, err = json.Marshal(s)
	require.NoError(t, err)
	d.SourceSHA256 = runtimePolicyDigest(d.SourceJSON)
	raw, err := json.Marshal(d)
	require.NoError(t, err)
	assets, err := RenderRuntimePolicyAssets(raw)
	require.NoError(t, err)
	assets[RuntimeResourceAssetName] = raw
	plan, err := DeriveRuntimeBootRequirements(raw, assets)
	require.NoError(t, err)
	source, err := d.Source()
	require.NoError(t, err)
	target := source.Limits
	target.HugePools = slices.Clone(source.HugePoolCeiling)
	require.NoError(t, normalImmutableBoundsTarget(plan, source, source.Limits))
	require.NoError(t, normalImmutableBoundsTarget(plan, source, target))
	require.Less(t, source.Limits.HugePools[0].Pages, target.HugePools[0].Pages)
	target.HugePools[0].Pages++
	require.Error(t, normalImmutableBoundsTarget(plan, source, target))
	bootstrap := BootstrapCommand{Identity: Identity{VMUID: s.Config.VMUID, ComputeInstanceID: s.Config.ComputeInstanceID}, IssuerEpoch: s.IssuerEpoch, BudgetCommitmentID: s.BudgetCommitmentID, Limits: source.Limits}
	require.NoError(t, sameBootstrapSource(source, bootstrap))
	bootstrap.Limits.HugePools = slices.Clone(source.HugePoolCeiling)
	require.Error(t, sameBootstrapSource(source, bootstrap))
}

func TestGuestHugeSourceCeilingRejectsInvalidVectors(t *testing.T) {
	d := guestPagePoolRuntimeFixture(t)
	for name, change := range map[string]func(*SourceConfig){
		"absent":      func(s *SourceConfig) { s.HugePoolCeiling = nil },
		"short":       func(s *SourceConfig) { s.HugePoolCeiling = s.HugePoolCeiling[:len(s.HugePoolCeiling)-1] },
		"size":        func(s *SourceConfig) { s.HugePoolCeiling[0].PageSizeKB++ },
		"below birth": func(s *SourceConfig) { s.HugePoolCeiling[0].Pages-- },
		"overflow":    func(s *SourceConfig) { s.HugePoolCeiling[0].Pages = ^s.HugePoolCeiling[0].Pages },
		"historical":  func(s *SourceConfig) { s.ProtocolVersion = 1 },
		"unknown":     func(s *SourceConfig) { s.ProtocolVersion = 3 },
	} {
		t.Run(name, func(t *testing.T) {
			s, err := d.Source()
			require.NoError(t, err)
			s.ProtocolVersion = 2
			s.HugePoolCeiling = slices.Clone(s.Limits.HugePools)
			change(&s)
			require.Error(t, s.Validate())
		})
	}
	var s SourceConfig
	require.Error(t, json.Unmarshal([]byte(`{"huge_pool_ceiling":null}`), &s))
}
