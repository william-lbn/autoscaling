package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
)

func TestCPUActionExplicitSitePolicy(t *testing.T) {
	raw, err := json.Marshal(cpureader.DemandConfig{SampleIntervalSeconds: 6, MaximumReadSeconds: 2, MaximumSampleGapSeconds: 12, GrowWindowSeconds: 20, ShrinkWindowSeconds: 40, CooldownSeconds: 30, GrowThresholdPermille: 800, ShrinkThresholdPermille: 200})
	if err != nil {
		t.Fatal(err)
	}
	const choice = `"cpuActions":{"enabled":true},`
	const ns = `"runtimeSelectionNamespace":"platform",`
	valid := `{"dsga":{"pollIntervalSeconds":1,` + choice + ns + `"cpuDemand":` + string(raw) + `,"cpuSamplingBudget":{"maxConcurrent":1,"minStartIntervalSeconds":3,"businessReserveTokens":1}}}`
	var cfg Config
	if err := decodeAgentConfig(strings.NewReader(strings.Replace(valid, choice, "", 1)), &cfg); err != nil || cfg.DSGA == nil || cfg.DSGA.CPUActions != nil {
		t.Fatal("changed observation defaults", err)
	}
	if err := decodeAgentConfig(strings.NewReader(valid), &cfg); err != nil || cfg.DSGA.CPUActions == nil || !cfg.DSGA.CPUActions.Enabled {
		t.Fatal("opt-in lost", err)
	}
	observe := strings.Replace(strings.Replace(valid, "true", "false", 1), `"pollIntervalSeconds":1`, `"pollIntervalSeconds":2`, 1)
	if err := decodeAgentConfig(strings.NewReader(observe), &cfg); err != nil || cfg.DSGA.CPUActions == nil || cfg.DSGA.CPUActions.Enabled {
		t.Fatal("observe-only configuration should not reserve write time", err)
	}
	for _, bad := range []string{
		strings.Replace(valid, ns, "", 1),
		strings.Replace(valid, `"pollIntervalSeconds":1`, `"pollIntervalSeconds":0`, 1),
		strings.Replace(valid, `"pollIntervalSeconds":1`, `"pollIntervalSeconds":2`, 1),
		strings.Replace(valid, `"pollIntervalSeconds":1`, `"pollIntervalSeconds":3`, 1),
		strings.Replace(valid, choice, choice+choice, 1),
		strings.Replace(valid, "enabled", "Enabled", 1),
		strings.Replace(valid, "true", "null", 1),
		strings.Replace(valid, "true", `true,"enabled":false`, 1),
		`{"dsga":{"cpuActions":{"enabled":true}}}`,
	} {
		if err := decodeAgentConfig(strings.NewReader(bad), &cfg); err == nil {
			t.Fatal("accepted unbound or ambiguous site policy")
		}
	}
}
