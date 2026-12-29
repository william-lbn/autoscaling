package agent

import (
	"encoding/json"
	"strings"
	"testing"

	"k8s.io/client-go/util/flowcontrol"

	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
	"github.com/neondatabase/autoscaling/pkg/dsga/owner"
)

func TestCPUDemandConfigExactKeys(t *testing.T) {
	limits := cpureader.DemandConfig{SampleIntervalSeconds: 6, MaximumReadSeconds: 1,
		MaximumSampleGapSeconds: 12, GrowWindowSeconds: 20, ShrinkWindowSeconds: 40,
		CooldownSeconds: 30, GrowThresholdPermille: 800, ShrinkThresholdPermille: 200}
	raw, err := json.Marshal(limits)
	if err != nil {
		t.Fatal(err)
	}
	document := `{"dsga":{"cpuDemand":` + string(raw) + `,"cpuSamplingBudget":{"maxConcurrent":1,"minStartIntervalSeconds":3,"businessReserveTokens":1}}}`
	var got Config
	if err := decodeAgentConfig(strings.NewReader(document), &got); err != nil ||
		got.DSGA == nil || got.DSGA.CPUDemand == nil || *got.DSGA.CPUDemand != limits {
		t.Fatal("canonical settings lost", err)
	}
	for _, bad := range []string{
		document + `{}`,
		`{"dsga":{"cpuDemand":null}}`,
		`{"dsga":{"cpuDemand":{}}}`,
		strings.Replace(document, `"dsga":`, `"dsga":null,"dsga":`, 1),
		strings.Replace(document, `"cpuDemand":`, `"cpuDemand":null,"cpuDemand":`, 1),
		strings.Replace(document, `"cpuDemand"`, `"CPUDemand"`, 1),
		strings.Replace(document, `"sampleIntervalSeconds"`, `"SampleIntervalSeconds"`, 1),
		strings.Replace(document, `"sampleIntervalSeconds":6`, `"sampleIntervalSeconds":null`, 1),
		strings.Replace(document, `"sampleIntervalSeconds":6`, `"sampleIntervalSeconds":7,"sampleIntervalSeconds":6`, 1),
		strings.Replace(document, `"cpuDemand"`, `"other":false,"cpuDemand"`, 1),
	} {
		if err := decodeAgentConfig(strings.NewReader(bad), &got); err == nil {
			t.Fatal("accepted ambiguous configuration", bad)
		}
		if got.DSGA == nil || got.DSGA.CPUDemand == nil || *got.DSGA.CPUDemand != limits {
			t.Fatal("invalid input changed prior settings")
		}
	}
}

func TestCPUDemandConfigAbsent(t *testing.T) {
	for _, raw := range []string{`{}`, `{"dsga":null}`, `{"dsga":{}}`} {
		var got Config
		if err := decodeAgentConfig(strings.NewReader(raw), &got); err != nil || got.DSGA != nil && (got.DSGA.CPUDemand != nil || got.DSGA.CPUSamplingBudget != nil) {
			t.Fatal("implicit CPU observation", err)
		}
	}
}

func TestCPUSamplingBudgetConfig(t *testing.T) {
	demand := cpureader.DemandConfig{SampleIntervalSeconds: 6, MaximumReadSeconds: 5,
		MaximumSampleGapSeconds: 18, GrowWindowSeconds: 20, ShrinkWindowSeconds: 40,
		CooldownSeconds: 30, GrowThresholdPermille: 800, ShrinkThresholdPermille: 200}
	raw, err := json.Marshal(demand)
	if err != nil {
		t.Fatal(err)
	}
	policy := `"cpuDemand":` + string(raw)
	budget := `"cpuSamplingBudget":{"maxConcurrent":2,"minStartIntervalSeconds":3,"businessReserveTokens":1}`
	document := `{"dsga":{` + policy + "," + budget + `}}`
	var got Config
	if err := decodeAgentConfig(strings.NewReader(document), &got); err != nil ||
		got.DSGA == nil || got.DSGA.CPUSamplingBudget == nil ||
		got.DSGA.CPUSamplingBudget.BusinessReserveTokens != 1 ||
		got.DSGA.CPUSamplingBudget.MaxConcurrent != 2 || got.DSGA.CPUSamplingBudget.MinStartIntervalSeconds != 3 {
		t.Fatal("explicit process sampling limits lost", err)
	}
	original := got.DSGA
	work := flowcontrol.NewTokenBucketRateLimiter(1, 1)
	shared, err := owner.NewCPUSamplingBudget(1, 2, demand, *original.CPUSamplingBudget)
	if err != nil {
		t.Fatal(err)
	}
	other, err := owner.NewCPUSamplingBudget(1, 2, demand, *original.CPUSamplingBudget)
	if err != nil {
		t.Fatal(err)
	}
	if original.sharedCPUSamplingBudget(shared, shared, shared) != shared ||
		original.sharedCPUSamplingBudget(work, shared, shared) != nil ||
		original.sharedCPUSamplingBudget(shared, other, shared) != nil ||
		original.sharedCPUSamplingBudget(shared, shared, other) != nil {
		t.Fatal("sampling requires all three clients to share the same process budget")
	}
	for _, bad := range []string{
		`{"dsga":{` + policy + `}}`, `{"dsga":{` + budget + `}}`,
		strings.Replace(document, budget, budget+","+budget, 1),
		strings.Replace(document, budget, `"cpuSamplingBudget":null`, 1),
		strings.Replace(document, "cpuSamplingBudget", "CpuSamplingBudget", 1),
		strings.Replace(document, `,"businessReserveTokens":1`, ``, 1),
		strings.Replace(document, `,"businessReserveTokens":1`, `,"businessReserveTokens":0`, 1),
		strings.Replace(document, `,"businessReserveTokens":1`, `,"businessReserveTokens":2147483648`, 1),
		strings.Replace(document, `,"businessReserveTokens":1`, `,"businessReserveTokens":null`, 1),
		strings.Replace(document, `,"businessReserveTokens":1`, `,"businessReserveTokens":1.5`, 1),
		strings.Replace(document, `,"businessReserveTokens":1`, `,"businessReserveTokens":1,"businessReserveTokens":1`, 1),
		strings.Replace(document, `,"businessReserveTokens":1`, `,"BusinessReserveTokens":1`, 1),
		strings.Replace(document, "maxConcurrent", "MaxConcurrent", 1),
		strings.Replace(document, `"maxConcurrent":2,`, "", 1),
		strings.Replace(document, `"maxConcurrent":2,`, `"maxConcurrent":2,"maxConcurrent":2,`, 1),
		strings.Replace(document, `"maxConcurrent":2`, `"maxConcurrent":null`, 1),
		strings.Replace(document, `"maxConcurrent":2`, `"maxConcurrent":0`, 1),
		strings.Replace(document, `"maxConcurrent":2`, `"maxConcurrent":3`, 1),
		strings.Replace(document, `"maxConcurrent":2`, `"maxConcurrent":1.5`, 1),
		strings.Replace(document, `"minStartIntervalSeconds":3`, `"minStartIntervalSeconds":7`, 1),
		strings.Replace(document, `"minStartIntervalSeconds":3`, `"minStartIntervalSeconds":0`, 1),
		strings.Replace(document, `"minStartIntervalSeconds":3`, `"minStartIntervalSeconds":3,"extra":0`, 1),
	} {
		if err := decodeAgentConfig(strings.NewReader(bad), &got); err == nil || got.DSGA != original {
			t.Fatal("ambiguous, unpaired or excessive budget accepted, or live settings changed", bad)
		}
	}
}
