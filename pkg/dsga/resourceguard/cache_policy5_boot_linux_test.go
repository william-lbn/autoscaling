//go:build linux

package resourceguard

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestCachePolicy5BootRetainsMetadataMarkersAndRejectsLegacyNative(t *testing.T) {
	raw, assets := metadataWiringAssets(t, metadataWiringDocument(t))
	var d RuntimeDocument
	require.NoError(t, json.Unmarshal(raw, &d))
	source, e := d.Source()
	require.NoError(t, e)
	var p NormalSplitTopologyPolicy
	require.NoError(t, json.Unmarshal(assets["dsga-normal-split.json"], &p))
	require.NoError(t, validateCachePolicy5NativeAssets(p, source, nil), "old metadata profile has no extra cache authority")
	p.ProtocolVersion = 5
	p.PrivateBaseFloorBytes = p.PrivateMemoryMaxBytes
	require.NoError(t, p.validate())
	require.NoError(t, normalSplitBootMarkerForPolicy(NormalSplitMetadataTopologyKernelArg, p))
	require.Error(t, normalSplitBootMarkerForPolicy(NormalSplitTopologyKernelArg, p))
	require.Error(t, normalSplitBootMarkerForPolicy(NormalSplitMetadataTopologyKernelArg+" "+NormalSplitMetadataTopologyKernelArg, p))
	require.Error(t, validateCachePolicy5NativeAssets(p, source, nil))
	require.Error(t, validateCachePolicy5NativeAssets(p, source, assets), "old Native1 cannot opt in via only topology5")
	original := assets["dsga-native-birth.json"]
	var object map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(original, &object))
	object["protocol_version"] = json.RawMessage("2")
	object["cache_allocation_protocol_version"] = json.RawMessage("3")
	object["resource_source_sha256"] = json.RawMessage(`"` + p.ResourceSourceSHA256 + `"`)
	object["runtime_document_sha256"] = json.RawMessage(`"` + p.RuntimeDocumentSHA256 + `"`)
	// 没有发布过的完整Native2字段/资格不能仅由两个版本标量伪造。
	object["unexpected_budget_override"] = json.RawMessage(`"1"`)
	assets["dsga-native-birth.json"], e = json.Marshal(object)
	require.NoError(t, e)
	require.Error(t, validateCachePolicy5NativeAssets(p, source, assets))
}
