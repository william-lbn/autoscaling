package runtimeselection

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/policy"
	"github.com/stretchr/testify/require"
)

func TestCacheAutomaticRuntimeKeepsManualAndLegacySources(t *testing.T) {
	binding, cm := selectedFixture()
	var original Selection
	require.NoError(t, json.Unmarshal([]byte(cm.Data[DataKey]), &original))
	raw, err := json.Marshal(original)
	require.NoError(t, err)
	require.Equal(t, cm.Data[DataKey], string(raw))
	claim := budget.QualificationSource{Claim: budget.ObjectRef{Name: "allocation-source", UID: "allocation-original-uid"}, SHA256: strings.Repeat("b", 64)}
	manual, err := WithCacheAllocationQualification(original, claim)
	require.NoError(t, err)
	require.EqualValues(t, 2, manual.ProtocolVersion)
	config := CachePolicySelection{TenantID: strings.Repeat("a", 32), TimelineID: strings.Repeat("b", 32), RequestDeadlineSeconds: 120,
		Policy: policy.CacheConfig{
			Targets:               []policy.CacheTarget{{ID: "cold", SharedBuffers: 128}, {ID: "warm", SharedBuffers: 512, LFCLimitBytes: 32 << 20}},
			Edges:                 []policy.CacheEdge{{From: "cold", To: "warm"}, {From: "warm", To: "cold"}},
			SampleIntervalSeconds: 2, MaximumSampleGapSeconds: 8, GrowWindowSeconds: 4, ShrinkWindowSeconds: 10,
			CooldownSeconds: 7, UseLimitPermille: 800, NormalGuardPermille: 900,
		}}
	next, err := WithAutomaticCachePolicy(manual, config)
	require.NoError(t, err)
	require.EqualValues(t, 3, next.ProtocolVersion)
	require.Equal(t, original.Qualification, next.Qualification)
	require.Equal(t, &claim, next.CacheAllocationQualification)
	require.Nil(t, next.Automatic)
	config.Policy.Targets[0].ID = "caller-target"
	require.Equal(t, "cold", next.CacheAutomatic.Policy.Targets[0].ID)
	raw, err = json.Marshal(next)
	require.NoError(t, err)
	cm.Data[DataKey] = string(raw)
	decoded, err := Decode(cm, binding, "platform")
	require.NoError(t, err)
	require.Equal(t, next, decoded)
	for name, mutate := range map[string]func(*Selection){
		"legacy_receives_v3_settings": func(s *Selection) { s.ProtocolVersion = 1 },
		"manual_receives_v3_settings": func(s *Selection) { s.ProtocolVersion = 2 },
		"missing_source":              func(s *Selection) { s.CacheAllocationQualification = nil },
		"second_budget":               func(s *Selection) { s.Automatic = &policy.Config{} },
		"missing_branch":              func(s *Selection) { changed := *s.CacheAutomatic; changed.TimelineID = ""; s.CacheAutomatic = &changed },
	} {
		t.Run(name, func(t *testing.T) {
			changed := next
			mutate(&changed)
			require.Error(t, changed.Validate())
		})
	}
	next.SuspensionOperation = "original-suspension"
	require.NoError(t, next.Validate())
}
