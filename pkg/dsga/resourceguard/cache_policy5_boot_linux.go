//go:build linux

package resourceguard

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// 额外同源轴不改变旧metadata profile的Kernel2/memory2/initial8或零池规则。
// 真正新Native2型由原reader完整解码/validate；下面只再核精确跨资产绑定，
// 不把未认识的新wire投成旧Native1，也不凭数字floor发Source资格。
func validateCachePolicy5NativeAssets(split NormalSplitTopologyPolicy, source SourceConfig, assets map[string][]byte) error {
	if split.ProtocolVersion != 5 {
		return nil
	}
	if split.validate() != nil {
		return fmt.Errorf("cache policy5 floor is invalid")
	}
	raw, has := assets["dsga-native-birth.json"]
	if !has {
		return fmt.Errorf("cache policy5 needs original Native2 asset")
	}
	var native nativeBirthPolicy
	if json.Unmarshal(raw, &native) != nil || native.validate() != nil {
		return fmt.Errorf("cache policy5 original Native2 is unsupported or invalid")
	}
	var view struct {
		ProtocolVersion uint32 `json:"protocol_version"`
		CacheVersion    uint32 `json:"cache_allocation_protocol_version"`
		RuntimeSHA      string `json:"runtime_document_sha256"`
		SourceSHA       string `json:"resource_source_sha256"`
		Prewarm         *struct {
			ProtocolVersion uint32         `json:"protocol_version"`
			Enabled         bool           `json:"enabled"`
			PG              control.Uint64 `json:"pg_private_reserve_bytes"`
			Outside         control.Uint64 `json:"compute_outside_reserve_bytes"`
		} `json:"prewarm_envelope"`
	}
	if json.Unmarshal(raw, &view) != nil || view.ProtocolVersion != 2 || view.CacheVersion != 3 ||
		view.RuntimeSHA != split.RuntimeDocumentSHA256 || view.SourceSHA != split.ResourceSourceSHA256 {
		return fmt.Errorf("cache policy5 must retain exact Native2/cache3/runtime/Source")
	}
	if view.Prewarm != nil && (view.Prewarm.ProtocolVersion != 1 ||
		view.Prewarm.PG > split.PrivateBaseFloorBytes || view.Prewarm.Outside > source.Limits.SystemMemoryMaxBytes ||
		!view.Prewarm.Enabled && (view.Prewarm.PG != 0 || view.Prewarm.Outside != 0)) {
		return fmt.Errorf("cache policy5 P0/System omit original fixed prewarm reserve")
	}
	return nil
}
