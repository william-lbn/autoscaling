//go:build linux

package resourceguard

import (
	"bytes"
	"encoding/json"
	"os"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

func compactFixtureDocument(t *testing.T, source SourceConfig, templates []byte) []byte {
	t.Helper()
	d := runtimeTemplatesSetBlob(runtimeTemplatesDocumentFixture(t), templates)
	d.ProtocolVersion = 3
	d.ComputeStartup = &RuntimeComputeStartup{ProtocolVersion: 1, WorkloadName: "template-compact-endpoint", NativeConfigSHA256: strings.Repeat("23", 32), ControlKeyID: "compact-key"}
	var err error
	d.SourceJSON, err = json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	d.SourceSHA256 = physicalDigest(d.SourceJSON)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func TestCompactRuntimeTemplateSelectsExactFixedSource(t *testing.T) {
	source := compactBindingSource(t)
	raw := compactRoleRuntimeFixture(t, source)
	assets, err := RenderRuntimePolicyAssets(raw)
	if err != nil || len(assets) != 6 {
		t.Fatalf("production bound Compact assets did not render: %v", err)
	}
	physical := assets["dsga-physical-kernel.json"]
	if !bytes.Contains(physical, []byte(CompactFixedV1PhysicalKernelProfileID)) {
		t.Fatal("Compact assets selected a dynamic kernel")
	}
	var old PhysicalKernelOriginPolicy
	if json.Unmarshal(physical, &old) == nil {
		t.Fatal("legacy dynamic capture admitted Compact physical policy")
	}
	if _, err := compactKernelRoleTargets(raw, source); err != nil {
		t.Fatal(err)
	}
	if _, err := compactInitialRolePolicy(raw, source.Limits); err != nil {
		t.Fatal(err)
	}
	var document RuntimeDocument
	if err := json.Unmarshal(raw, &document); err != nil {
		t.Fatal(err)
	}
	stale := bytes.Replace(document.PolicyTemplatesJSON, []byte(compactFixedKernelBuild().KernelNotesSHA256), []byte(strings.Repeat("ab", 32)), 1)
	if _, err := RenderRuntimePolicyAssets(compactFixtureDocument(t, source, stale)); err == nil {
		t.Fatal("changed Compact kernel notes were accepted")
	}
	source.CompactBoot = nil
	if _, err := RenderRuntimePolicyAssets(compactFixtureDocument(t, source, document.PolicyTemplatesJSON)); err == nil {
		t.Fatal("the production renderer accepted Compact assets without the fixed startup contract")
	}
}

func TestCompactRuntimeTemplateR21PilotCatalog(t *testing.T) {
	path := os.Getenv("DSGA_COMPACT_228_PILOT")
	if path == "" {
		t.Skip("the isolated site catalog is a separate acceptance artifact")
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var catalog struct {
		Releases []struct {
			Creation struct {
				Flavor string `json:"flavor_id"`
				Major  int    `json:"postgres_version"`
				VM     struct {
					Compact *bootprotocol.CompactBoot `json:"compact_boot"`
					Limits  Limits                    `json:"resource_limits"`
					Guest   struct {
						Templates json.RawMessage `json:"policy_templates"`
					} `json:"generic_guest"`
				} `json:"vm"`
			} `json:"creation"`
		} `json:"releases"`
	}
	if err := json.Unmarshal(data, &catalog); err != nil {
		t.Fatal(err)
	}
	seen := make(map[int]bool)
	for _, entry := range catalog.Releases {
		policy := entry.Creation
		if policy.Flavor != "compact" {
			continue
		}
		source := compactBindingSource(t)
		source.Limits, source.CompactBoot = policy.VM.Limits, policy.VM.Compact
		raw := compactFixtureDocument(t, source, policy.VM.Guest.Templates)
		if _, err := RenderRuntimePolicyAssets(raw); err != nil {
			t.Fatalf("real PG%d Controller asset gate: %v", policy.Major, err)
		}
		if version, err := deriveArrayAuthorityRuntimeProtocol(raw, source); err != nil || version != 1 {
			t.Fatalf("real PG%d original array authority: version=%d error=%v", policy.Major, version, err)
		}
		if plan, err := deriveCompactRolePlan(raw, source); err != nil || !plan.matches(raw) {
			t.Fatalf("PG%d Compact targets: %v", policy.Major, err)
		}
		checkCompactArrayRuntimePolicy(t, raw, source)
		seen[policy.Major] = true
	}
	if len(seen) != 2 || !seen[17] || !seen[18] {
		t.Fatal("expected the two exact private site profiles")
	}
}
