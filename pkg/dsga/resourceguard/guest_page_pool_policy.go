package resourceguard

import (
	"bytes"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

const GuestPagePoolStageProtocolVersion uint32 = 1
const GuestPagePoolStageScope = "guest-dynamic-array-pool-stage-v1"

// 静态选择不授资源许可。最终完整预算始终来自同原Source；早期零池只是事实阶段。
type GuestPagePoolStagePolicy struct {
	ProtocolVersion             uint32 `json:"protocol_version"`
	Scope                       string `json:"scope"`
	Kind                        string `json:"kind"`
	EarlyPool                   string `json:"early_pool"`
	FinalPool                   string `json:"final_pool"`
	Phase                       string `json:"phase"`
	NormalMemoryExcludesHugeTLB bool   `json:"normal_memory_excludes_hugetlb"`
}

func (p GuestPagePoolStagePolicy) Validate() error {
	if p.ProtocolVersion != 1 || p.Scope != GuestPagePoolStageScope || p.Kind != "hugetlb" || p.EarlyPool != "zero" || p.FinalPool != "original-source-limits" || p.Phase != "root-bootstrap-before-pg" || !p.NormalMemoryExcludesHugeTLB {
		return fmt.Errorf("incomplete original Guest page-pool stage policy")
	}
	return nil
}
func (p *GuestPagePoolStagePolicy) UnmarshalJSON(raw []byte) error {
	type plain GuestPagePoolStagePolicy
	var n plain
	if e := control.UnmarshalObject(raw, &n); e != nil {
		return e
	}
	if e := GuestPagePoolStagePolicy(n).Validate(); e != nil {
		return e
	}
	*p = GuestPagePoolStagePolicy(n)
	return nil
}

// CP/创建侧只校原envelope2静态模板，不表示ISO/预算/内核计费模式已通过。
func GuestPagePoolStageFromTemplatesJSON(raw []byte) (GuestPagePoolStagePolicy, error) {
	templates, e := parseRuntimePolicyTemplates(raw)
	if e != nil {
		return GuestPagePoolStagePolicy{}, e
	}
	if templates.ProtocolVersion != 2 || templates.GuestPagePool == nil {
		return GuestPagePoolStagePolicy{}, fmt.Errorf("Guest page-pool stage requires original template envelope2")
	}
	return *templates.GuestPagePool, nil
}

// 私有有效策略由完整原Runtime和原Source准确SHA生成，不能由请求/子阶段自报。
type guestPagePoolEffectivePolicy struct {
	GuestPagePoolStagePolicy
	RuntimeDocumentSHA256 string `json:"runtime_document_sha256"`
	ResourceSourceSHA256  string `json:"resource_source_sha256"`
}

func deriveGuestPagePoolEffective(raw []byte, d RuntimeDocument, source SourceConfig) (guestPagePoolEffectivePolicy, error) {
	var zero guestPagePoolEffectivePolicy
	templates, e := parseRuntimePolicyTemplates(d.PolicyTemplatesJSON)
	if e != nil {
		return zero, e
	}
	if d.ProtocolVersion != 4 {
		if templates.ProtocolVersion != 1 || templates.GuestPagePool != nil {
			return zero, fmt.Errorf("Guest page-pool envelope on historical runtime")
		}
		return zero, nil
	}
	if templates.ProtocolVersion != 2 || templates.GuestPagePool == nil || len(templates.Templates) != len(runtimePolicyAssetOrder) || d.SourceSHA256 != physicalDigest(d.SourceJSON) || source.Validate() != nil {
		return zero, fmt.Errorf("runtime4 requires complete original Guest page-pool/source prefix")
	}
	canonical, e := json.Marshal(d)
	if e != nil || !bytes.Equal(canonical, raw) {
		return zero, fmt.Errorf("Guest page-pool requires exact canonical runtime bytes")
	}
	if e = templates.GuestPagePool.Validate(); e != nil {
		return zero, e
	}
	return guestPagePoolEffectivePolicy{*templates.GuestPagePool, physicalDigest(raw), d.SourceSHA256}, nil
}
func (p guestPagePoolEffectivePolicy) enabled() bool { return p.ProtocolVersion == 1 }
func (p guestPagePoolEffectivePolicy) sha() (string, error) {
	if !p.enabled() || p.Validate() != nil || !physicalDigestValid(p.RuntimeDocumentSHA256) || !physicalDigestValid(p.ResourceSourceSHA256) {
		return "", fmt.Errorf("original effective Guest page-pool policy missing")
	}
	raw, e := json.Marshal(p)
	if e != nil {
		return "", e
	}
	return physicalDigest(raw), nil
}
func guestPagePoolReferenceValid(version uint32, digest string) error {
	if version == 0 && digest == "" {
		return nil
	}
	if version != 1 || !physicalDigestValid(digest) {
		return fmt.Errorf("invalid original Guest page-pool policy reference")
	}
	return nil
}
func validateGuestPagePoolReferenceJSON(raw []byte, version uint32, digest string) error {
	var fields map[string]json.RawMessage
	if e := json.Unmarshal(raw, &fields); e != nil {
		return e
	}
	a, hasA := fields["guest_page_pool_protocol_version"]
	b, hasB := fields["guest_page_pool_policy_sha256"]
	if hasA || hasB {
		if !hasA || !hasB || bytes.Equal(bytes.TrimSpace(a), []byte("null")) || bytes.Equal(bytes.TrimSpace(b), []byte("null")) || version != 1 || !physicalDigestValid(digest) {
			return fmt.Errorf("Guest page-pool reference group must be complete/non-null")
		}
	}
	return guestPagePoolReferenceValid(version, digest)
}

// 只选择静态文档版本。原VM/Secret/CPU/profile授权仍由调用者及完整生产者核验。
func RuntimeProtocolForPolicyTemplates(raw []byte, hasCompute bool) (uint32, error) {
	if len(raw) == 0 {
		if hasCompute {
			return 0, fmt.Errorf("Compute startup requires original policy templates")
		}
		return 1, nil
	}
	templates, e := parseRuntimePolicyTemplates(raw)
	if e != nil {
		return 0, e
	}
	if templates.ProtocolVersion == 2 {
		if !hasCompute {
			return 0, fmt.Errorf("Runtime4 requires original Compute startup selection")
		}
		return 4, nil
	}
	if hasCompute {
		return 3, nil
	}
	return 2, nil
}

// 嵌入静态策略的Unmarshal方法不能代替私有完整策略的解码，否则会丢失/拒绝原
// Runtime/Source摘要。这里完整列出wire键，保持严格未知键/重复/null校验。
func (p *guestPagePoolEffectivePolicy) UnmarshalJSON(raw []byte) error {
	var n struct {
		ProtocolVersion             uint32 `json:"protocol_version"`
		Scope                       string `json:"scope"`
		Kind                        string `json:"kind"`
		EarlyPool                   string `json:"early_pool"`
		FinalPool                   string `json:"final_pool"`
		Phase                       string `json:"phase"`
		NormalMemoryExcludesHugeTLB bool   `json:"normal_memory_excludes_hugetlb"`
		RuntimeDocumentSHA256       string `json:"runtime_document_sha256"`
		ResourceSourceSHA256        string `json:"resource_source_sha256"`
	}
	if e := control.UnmarshalObject(raw, &n); e != nil {
		return e
	}
	v := guestPagePoolEffectivePolicy{GuestPagePoolStagePolicy{n.ProtocolVersion, n.Scope, n.Kind, n.EarlyPool, n.FinalPool, n.Phase, n.NormalMemoryExcludesHugeTLB}, n.RuntimeDocumentSHA256, n.ResourceSourceSHA256}
	if _, e := v.sha(); e != nil {
		return e
	}
	*p = v
	return nil
}
