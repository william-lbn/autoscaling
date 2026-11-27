package resourceguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math"
	"strconv"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

const nativeBirthPolicyScopeV2 = "neon-native-birth-policy-v2"
const dynamicArrayProviderEnvironment = "NEON_DSGA_DYNAMIC_ARRAY_PROVIDER"

// NativeArrayProviderPolicy 只来自原只读镜像/创建策略，不是租户资源票据。
// 使用可比较的值结构，保持原 Pending/Source 的值冻结与精确恢复比较。
type NativeArrayProviderPolicy struct {
	ProtocolVersion    uint32    `json:"protocol_version"`
	Kind               string    `json:"kind"`
	PageBytes          [4]uint32 `json:"page_bytes"`
	MainSharedProvider string    `json:"main_shared_provider"`
	HugetlbShmGroupGID uint32    `json:"hugetlb_shm_group_gid"`
}

func (p NativeArrayProviderPolicy) empty() bool { return p == (NativeArrayProviderPolicy{}) }

func (p NativeArrayProviderPolicy) Validate() error {
	if p.ProtocolVersion != 1 || p.Kind != "hugetlb" || p.MainSharedProvider != "normal" ||
		p.HugetlbShmGroupGID == 0 || p.HugetlbShmGroupGID == math.MaxUint32 {
		return fmt.Errorf("unsupported original dynamic array provider policy")
	}
	for _, page := range p.PageBytes {
		if page < 2<<20 || page > 1<<30 || page&(page-1) != 0 || page != p.PageBytes[0] {
			return fmt.Errorf("original HugeTLB arrays require one supported power-of-two granule")
		}
	}
	return nil
}

func (p *NativeArrayProviderPolicy) UnmarshalJSON(raw []byte) error {
	type plain NativeArrayProviderPolicy
	var value plain
	if err := control.UnmarshalObject(raw, &value); err != nil {
		return err
	}
	if err := NativeArrayProviderPolicy(value).Validate(); err != nil {
		return err
	}
	*p = NativeArrayProviderPolicy(value)
	return nil
}

// 只生成配置，不签发资源资格；原 GID 必须由固定镜像账号/内核 peer 得到。
type NativeArrayProviderSettings struct {
	EnvironmentEntry string            `json:"environment_entry,omitempty"`
	PostgresConfig   map[string]string `json:"postgres_config"`
}

func (p NativeArrayProviderPolicy) Settings(originalPGGID uint32) (NativeArrayProviderSettings, error) {
	value := NativeArrayProviderSettings{PostgresConfig: map[string]string{}}
	if p.empty() {
		return value, nil
	}
	if err := p.Validate(); err != nil {
		return value, err
	}
	if originalPGGID == 0 || originalPGGID != p.HugetlbShmGroupGID {
		return value, fmt.Errorf("HugeTLB policy differs from original postgres group")
	}
	kb := strconv.FormatUint(uint64(p.PageBytes[0])/1024, 10)
	value.EnvironmentEntry = dynamicArrayProviderEnvironment + "=hugetlb:" + kb
	value.PostgresConfig["dynamic_shared_buffers_provider"] = "hugetlb"
	value.PostgresConfig["dynamic_shared_buffers_huge_page_size"] = kb + "kB"
	// 首个受管组合固定主段 normal，避免另一次隐式主段巨页占用/预约。
	value.PostgresConfig["huge_pages"] = "off"
	return value, nil
}

// NativeArrayProviderSettingsFromPolicyJSON 用于原创建/发行配置生成。
// 它保留严格策略校验；返回配置不表示 ISO 来源、Root 出生或预算已通过。
func NativeArrayProviderSettingsFromPolicyJSON(raw []byte, originalPGGID uint32) (NativeArrayProviderSettings, error) {
	var policy nativeBirthPolicy
	if err := json.Unmarshal(raw, &policy); err != nil {
		return NativeArrayProviderSettings{}, err
	}
	return policy.ArrayProvider.Settings(originalPGGID)
}

// 已承诺的全 Guest 池覆盖四数组；不把它再加到 normal 数组成本。
// target 可为 N0 或原运行目标，不能用最大 VA 预约推算已取得物理页。
func (p NativeArrayProviderPolicy) requiredBytes(target uint32, elements [4]uint64) (uint64, error) {
	if p.Validate() != nil || target == 0 {
		return 0, fmt.Errorf("original HugeTLB target missing")
	}
	var total uint64
	for i, element := range elements {
		page := uint64(p.PageBytes[i])
		if element == 0 || uint64(target) > (math.MaxUint64-(page-1))/element {
			return 0, fmt.Errorf("HugeTLB array geometry overflows")
		}
		bytes := (uint64(target)*element + page - 1) &^ (page - 1)
		if bytes > math.MaxUint64-total {
			return 0, fmt.Errorf("HugeTLB array total overflows")
		}
		total += bytes
	}
	return total, nil
}

func (p NativeArrayProviderPolicy) validateBudget(target uint32, elements [4]uint64, limits Limits) error {
	if limits.Validate() != nil {
		return fmt.Errorf("original whole Guest budget is invalid")
	}
	need, err := p.requiredBytes(target, elements)
	if err != nil {
		return err
	}
	found := false
	for _, pool := range limits.HugePools {
		if uint64(pool.PageSizeKB)*1024 == uint64(p.PageBytes[0]) {
			if found || uint64(pool.Pages) > math.MaxUint64/uint64(p.PageBytes[0]) || uint64(pool.Pages)*uint64(p.PageBytes[0]) < need {
				return fmt.Errorf("original Guest HugeTLB pool does not cover all four arrays")
			}
			found = true
		}
	}
	if !found {
		return fmt.Errorf("original Guest budget omits selected HugeTLB hstate")
	}
	return nil
}

func (p nativeBirthPolicy) providerVersionValid() bool {
	if p.ProtocolVersion == 1 {
		return p.Scope == nativeBirthPolicyScope && p.ArrayProvider.empty() && p.PrewarmEnvelope.Empty() && p.CacheAllocationProtocolVersion == 0
	}
	if p.ProtocolVersion != 2 || p.Scope != nativeBirthPolicyScopeV2 {
		return false
	}
	if !p.ArrayProvider.empty() {
		return p.ArrayProvider.Validate() == nil
	}
	return !p.PrewarmEnvelope.Empty() || p.CacheAllocationProtocolVersion == 3
}
func (p nativeBirthPolicy) MarshalJSON() ([]byte, error) {
	type plain nativeBirthPolicy
	var provider *NativeArrayProviderPolicy
	var prewarm *PrewarmEnvelope
	if !p.ArrayProvider.empty() {
		v := p.ArrayProvider
		provider = &v
	}
	if !p.PrewarmEnvelope.Empty() {
		v := p.PrewarmEnvelope
		prewarm = &v
	}
	return json.Marshal(struct {
		plain
		Provider *NativeArrayProviderPolicy `json:"array_provider,omitempty"`
		Prewarm  *PrewarmEnvelope           `json:"prewarm_envelope,omitempty"`
	}{plain(p), provider, prewarm})
}
func validateNativeArrayProviderPresence(fields map[string]json.RawMessage, p nativeBirthPolicy) error {
	if raw, present := fields["array_provider"]; present {
		if bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || p.ArrayProvider.empty() {
			return fmt.Errorf("explicit array provider cannot be null or empty")
		}
	}
	return nil
}
