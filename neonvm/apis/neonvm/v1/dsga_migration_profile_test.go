package v1

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"os"
	"sigs.k8s.io/yaml"
	"strings"
	"testing"
)

func migrationProfileRefFixture() *DSGAMigrationProfileReference {
	return &DSGAMigrationProfileReference{ProtocolVersion: 1, Name: "portable-precopy-profile", UID: "profile-original-uid", SHA256: strings.Repeat("ab", 32)}
}
func TestMigrationProfileReferenceIsExactAndDoesNotChooseRuntime(t *testing.T) {
	for _, mode := range []string{"valid", "version0", "future", "name-path", "name-upper", "no-uid", "upper-sha", "short-sha"} {
		t.Run(mode, func(t *testing.T) {
			r := *migrationProfileRefFixture()
			switch mode {
			case "version0":
				r.ProtocolVersion = 0
			case "future":
				r.ProtocolVersion = 2
			case "name-path":
				r.Name = "../../profile"
			case "name-upper":
				r.Name = "Profile"
			case "no-uid":
				r.UID = ""
			case "upper-sha":
				r.SHA256 = strings.ToUpper(r.SHA256)
			case "short-sha":
				r.SHA256 = "ab"
			}
			err := r.Validate()
			if mode == "valid" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
	vm := hugeHostRuntimeVM()
	before, err := vm.Spec.DSGARuntimeHostMemoryBudget()
	require.NoError(t, err)
	vm.Spec.DSGABootstrap.MigrationProfile = migrationProfileRefFixture()
	after, err := vm.Spec.DSGARuntimeHostMemoryBudget()
	require.NoError(t, err)
	require.Equal(t, before, after)
	require.Equal(t, uint32(2), vm.Spec.DSGABootstrap.RuntimeContractVersion)
	raw, err := json.Marshal(vm.Spec.DSGABootstrap.MigrationProfile)
	require.NoError(t, err)
	var parsed DSGAMigrationProfileReference
	require.NoError(t, json.Unmarshal(raw, &parsed))
	require.Equal(t, *vm.Spec.DSGABootstrap.MigrationProfile, parsed)
	require.Error(t, json.Unmarshal([]byte(strings.TrimSuffix(string(raw), "}")+`,"namespace":"other"}`), &parsed))
	require.Error(t, json.Unmarshal([]byte(`null`), &parsed))
}
func TestMigrationProfileCannotBeAddedRemovedOrRetargetedWhileHeld(t *testing.T) {
	for _, mode := range []string{"same", "add", "remove", "name", "uid", "sha"} {
		t.Run(mode, func(t *testing.T) {
			old := hugeHostRuntimeVM()
			if mode != "add" {
				old.Spec.DSGABootstrap.MigrationProfile = migrationProfileRefFixture()
			}
			next := old.DeepCopy()
			switch mode {
			case "add":
				next.Spec.DSGABootstrap.MigrationProfile = migrationProfileRefFixture()
			case "remove":
				next.Spec.DSGABootstrap.MigrationProfile = nil
			case "name":
				next.Spec.DSGABootstrap.MigrationProfile.Name = "replacement"
			case "uid":
				next.Spec.DSGABootstrap.MigrationProfile.UID = "replacement"
			case "sha":
				next.Spec.DSGABootstrap.MigrationProfile.SHA256 = strings.Repeat("cd", 32)
			}
			err := next.validateDSGABootstrapUpdate(old)
			if mode == "same" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}

// 实际解析发布CRD，防止字段/CEL意外落入相邻结构，Go validator与发布schema都保留。
func TestMigrationProfilePublishedCRDUsesOriginalCreationField(t *testing.T) {
	raw, err := os.ReadFile("../../../config/crd/bases/vm.neon.tech_virtualmachines.yaml")
	require.NoError(t, err)
	var doc map[string]any
	require.NoError(t, yaml.Unmarshal(raw, &doc))
	at := func(v map[string]any, k string) map[string]any {
		x, ok := v[k].(map[string]any)
		require.True(t, ok, k)
		return x
	}
	spec := at(doc, "spec")
	versions, ok := spec["versions"].([]any)
	require.True(t, ok)
	require.NotEmpty(t, versions)
	v, ok := versions[0].(map[string]any)
	require.True(t, ok)
	schema := at(at(v, "schema"), "openAPIV3Schema")
	props := at(schema, "properties")
	bootstrap := at(at(at(at(props, "spec"), "properties"), "dsgaBootstrap"), "properties")
	profile := at(bootstrap, "migrationProfile")
	p := at(profile, "properties")
	require.Len(t, p, 4)
	for _, name := range []string{"protocolVersion", "name", "uid", "sha256"} {
		require.Contains(t, p, name)
	}
	require.ElementsMatch(t, []any{"protocolVersion", "name", "uid", "sha256"}, profile["required"])
	dsga := at(at(at(props, "spec"), "properties"), "dsgaBootstrap")
	rules, ok := dsga["x-kubernetes-validations"].([]any)
	require.True(t, ok)
	count := 0
	for _, r := range rules {
		m, ok := r.(map[string]any)
		require.True(t, ok)
		if m["message"] == "DSGA migration profile is immutable from creation" {
			require.Equal(t, "has(self.migrationProfile) == has(oldSelf.migrationProfile) && (!has(self.migrationProfile) || self.migrationProfile == oldSelf.migrationProfile)", m["rule"])
			count++
		}
	}
	require.Equal(t, 1, count)
}
