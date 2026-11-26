package resourceguard

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
	"strconv"
	"strings"
)

const PrewarmEnvelopeEnvironment = "NEON_DSGA_PREWARM_ENVELOPE_V1"
const PrewarmSourceEnvironment = "NEON_DSGA_PREWARM_SOURCE_V1"
const CacheAllocationControlEnvironment = "NEON_DSGA_CACHE_ALLOCATION_CONTROL_V1"

// 两域合计reserve为原Source中已包含的固定预算；其余operational参数只是硬边界，
// 不能再和reserve相加。disabled显式全0；全零结构仅代表legacy字段缺失。
type PrewarmEnvelope struct {
	ProtocolVersion            uint32         `json:"protocol_version"`
	Enabled                    bool           `json:"enabled"`
	PGPrivateReserveBytes      control.Uint64 `json:"pg_private_reserve_bytes"`
	ComputeOutsideReserveBytes control.Uint64 `json:"compute_outside_reserve_bytes"`
	MetadataDecodedMaxBytes    control.Uint64 `json:"metadata_decoded_max_bytes"`
	MetadataEncodedMaxBytes    control.Uint64 `json:"metadata_encoded_max_bytes"`
	DecompressWindowMaxBytes   control.Uint64 `json:"decompress_window_max_bytes"`
	WorkersMax                 uint32         `json:"workers_max"`
	BatchPagesMax              uint32         `json:"batch_pages_max"`
	RequestsPerSecondMax       uint32         `json:"requests_per_second_max"`
	TaskPagesMax               uint32         `json:"task_pages_max"`
	TaskLifetimeMSMax          uint32         `json:"task_lifetime_ms_max"`
}

func (p PrewarmEnvelope) Empty() bool { return p == (PrewarmEnvelope{}) }
func (p PrewarmEnvelope) Validate() error {
	if p.ProtocolVersion != 1 {
		return fmt.Errorf("unsupported original PrewarmEnvelope version")
	}
	if !p.Enabled {
		if p != (PrewarmEnvelope{ProtocolVersion: 1}) {
			return fmt.Errorf("disabled PrewarmEnvelope must retain explicit all-zero bounds")
		}
		return nil
	}
	if p.PGPrivateReserveBytes == 0 || p.ComputeOutsideReserveBytes == 0 || p.MetadataDecodedMaxBytes == 0 || p.MetadataEncodedMaxBytes == 0 || p.DecompressWindowMaxBytes == 0 || p.WorkersMax == 0 || p.BatchPagesMax == 0 || p.RequestsPerSecondMax == 0 || p.TaskPagesMax == 0 || p.TaskLifetimeMSMax == 0 || p.BatchPagesMax > p.TaskPagesMax {
		return fmt.Errorf("incomplete enabled original PrewarmEnvelope")
	}
	// 检查并存元数据/编码/解压窗口，不把此下限当精确native worker/DSM成本。
	total := uint64(p.MetadataDecodedMaxBytes)
	for _, n := range []uint64{uint64(p.MetadataEncodedMaxBytes), uint64(p.DecompressWindowMaxBytes)} {
		if n > math.MaxUint64-total {
			return fmt.Errorf("PrewarmEnvelope simultaneous byte bounds overflow")
		}
		total += n
	}
	if total > uint64(p.ComputeOutsideReserveBytes) {
		return fmt.Errorf("original Compute prewarm reserve lacks simultaneous buffers")
	}
	return nil
}
func (p *PrewarmEnvelope) UnmarshalJSON(raw []byte) error {
	type plain PrewarmEnvelope
	var n plain
	if e := control.UnmarshalObject(raw, &n); e != nil {
		return e
	}
	v := PrewarmEnvelope(n)
	if e := v.Validate(); e != nil {
		return e
	}
	*p = v
	return nil
}
func (p PrewarmEnvelope) Wire() (string, error) {
	if e := p.Validate(); e != nil {
		return "", e
	}
	enabled := uint64(0)
	if p.Enabled {
		enabled = 1
	}
	values := []uint64{enabled, uint64(p.PGPrivateReserveBytes), uint64(p.ComputeOutsideReserveBytes), uint64(p.MetadataDecodedMaxBytes), uint64(p.MetadataEncodedMaxBytes), uint64(p.DecompressWindowMaxBytes), uint64(p.WorkersMax), uint64(p.BatchPagesMax), uint64(p.RequestsPerSecondMax), uint64(p.TaskPagesMax), uint64(p.TaskLifetimeMSMax)}
	parts := []string{"v1"}
	for _, n := range values {
		parts = append(parts, strconv.FormatUint(n, 10))
	}
	return strings.Join(parts, ":"), nil
}
func ParsePrewarmEnvelopeWire(raw string) (PrewarmEnvelope, error) {
	var zero PrewarmEnvelope
	parts := strings.Split(raw, ":")
	if len(raw) > 512 || len(parts) != 12 || parts[0] != "v1" {
		return zero, fmt.Errorf("invalid original prewarm wire")
	}
	var n [11]uint64
	for i := range n {
		v, e := strconv.ParseUint(parts[i+1], 10, 64)
		if e != nil || strconv.FormatUint(v, 10) != parts[i+1] {
			return zero, fmt.Errorf("noncanonical original prewarm integer")
		}
		n[i] = v
	}
	if n[0] > 1 {
		return zero, fmt.Errorf("invalid original prewarm enabled value")
	}
	for _, v := range n[6:] {
		if v > math.MaxUint32 {
			return zero, fmt.Errorf("prewarm operational bound overflows")
		}
	}
	p := PrewarmEnvelope{1, n[0] == 1, control.Uint64(n[1]), control.Uint64(n[2]), control.Uint64(n[3]), control.Uint64(n[4]), control.Uint64(n[5]), uint32(n[6]), uint32(n[7]), uint32(n[8]), uint32(n[9]), uint32(n[10])}
	if e := p.Validate(); e != nil {
		return zero, e
	}
	return p, nil
}

type PrewarmSourceReference struct {
	RuntimeDocumentSHA256 string `json:"runtime_document_sha256"`
	ResourceSourceSHA256  string `json:"resource_source_sha256"`
	NativePolicySHA256    string `json:"native_policy_sha256"`
	EnvelopeWireSHA256    string `json:"envelope_wire_sha256"`
}

func (r PrewarmSourceReference) Validate() error {
	for _, s := range []string{r.RuntimeDocumentSHA256, r.ResourceSourceSHA256, r.NativePolicySHA256, r.EnvelopeWireSHA256} {
		if !physicalDigestValid(s) {
			return fmt.Errorf("original prewarm source reference incomplete")
		}
	}
	return nil
}
func (r PrewarmSourceReference) Wire() (string, error) {
	if e := r.Validate(); e != nil {
		return "", e
	}
	return strings.Join([]string{"v1", r.RuntimeDocumentSHA256, r.ResourceSourceSHA256, r.NativePolicySHA256, r.EnvelopeWireSHA256}, ":"), nil
}
func ParsePrewarmSourceReferenceWire(raw string) (PrewarmSourceReference, error) {
	var zero PrewarmSourceReference
	p := strings.Split(raw, ":")
	if len(raw) != 262 || len(p) != 5 || p[0] != "v1" {
		return zero, fmt.Errorf("invalid prewarm source wire")
	}
	r := PrewarmSourceReference{p[1], p[2], p[3], p[4]}
	if e := r.Validate(); e != nil {
		return zero, e
	}
	return r, nil
}
func (r PrewarmSourceReference) MatchesEnvelope(p PrewarmEnvelope) error {
	if e := r.Validate(); e != nil {
		return e
	}
	wire, e := p.Wire()
	if e != nil {
		return e
	}
	h := sha256.Sum256([]byte(wire))
	if hex.EncodeToString(h[:]) != r.EnvelopeWireSHA256 {
		return fmt.Errorf("prewarm wire differs from original Source ref")
	}
	return nil
}

func validatePrewarmPolicyPresence(fields map[string]json.RawMessage, p nativeBirthPolicy) error {
	if raw, ok := fields["prewarm_envelope"]; ok && (bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || p.PrewarmEnvelope.Empty()) {
		return fmt.Errorf("explicit PrewarmEnvelope cannot be null/empty")
	}
	if raw, ok := fields["cache_allocation_protocol_version"]; ok && (bytes.Equal(bytes.TrimSpace(raw), []byte("null")) || p.CacheAllocationProtocolVersion != 3) {
		return fmt.Errorf("explicit cache allocation must select protocol3")
	}
	return nil
}
func validateNativePrewarm(p nativeBirthPolicy) error {
	if p.CacheAllocationProtocolVersion != 0 && p.CacheAllocationProtocolVersion != 3 {
		return fmt.Errorf("unsupported original cache allocation contract")
	}
	if !p.PrewarmEnvelope.Empty() {
		if p.ProtocolVersion != 2 {
			return fmt.Errorf("PrewarmEnvelope requires explicit NativeBirthPolicy2")
		}
		if e := p.PrewarmEnvelope.Validate(); e != nil {
			return e
		}
	}
	if p.CacheAllocationProtocolVersion != 0 && (p.ProtocolVersion != 2 || p.PrewarmEnvelope.Empty()) {
		return fmt.Errorf("new cache allocation requires explicit prewarm enabled/disabled policy")
	}
	return nil
}
func validateNativePrewarmBudget(p nativeBirthPolicy, l Limits) error {
	if e := validateNativePrewarm(p); e != nil {
		return e
	}
	if p.PrewarmEnvelope.Empty() {
		return nil
	}
	if p.PrewarmEnvelope.PGPrivateReserveBytes > l.MemoryMaxBytes || p.PrewarmEnvelope.ComputeOutsideReserveBytes > l.SystemMemoryMaxBytes || p.PrewarmEnvelope.ComputeOutsideReserveBytes > l.OutsideUpperBytes {
		return fmt.Errorf("prewarm reserves exceed original parent/System domains")
	}
	return nil
}

type NativePolicyLaunchSettings struct {
	Environment   []string                `json:"environment"`
	PrewarmSource *PrewarmSourceReference `json:"prewarm_source,omitempty"`
}

func nativePolicyLaunchSettings(b nativeBirthSourceBinding) (NativePolicyLaunchSettings, error) {
	out := NativePolicyLaunchSettings{}
	p := b.Policy
	if e := p.validate(); e != nil {
		return out, e
	}
	if !physicalDigestValid(b.PolicySHA256) {
		return out, fmt.Errorf("original native policy byte hash missing")
	}
	if p.CacheAllocationProtocolVersion == 3 {
		out.Environment = append(out.Environment, CacheAllocationControlEnvironment+"=enabled-v1")
	}
	if !p.PrewarmEnvelope.Empty() {
		wire, e := p.PrewarmEnvelope.Wire()
		if e != nil {
			return out, e
		}
		h := sha256.Sum256([]byte(wire))
		r := PrewarmSourceReference{p.RuntimeDocumentSHA256, p.ResourceSourceSHA256, b.PolicySHA256, hex.EncodeToString(h[:])}
		ref, e := r.Wire()
		if e != nil {
			return out, e
		}
		out.PrewarmSource = &r
		out.Environment = append(out.Environment, PrewarmEnvelopeEnvironment+"="+wire, PrewarmSourceEnvironment+"="+ref)
	}
	return out, nil
}

// 创建/Compute消费的静态生成器只用准确effective policy字节，不能据此声明Root已出生。
func NativePolicyLaunchSettingsFromPolicyJSON(raw []byte) (NativePolicyLaunchSettings, error) {
	var p nativeBirthPolicy
	if e := json.Unmarshal(raw, &p); e != nil {
		return NativePolicyLaunchSettings{}, e
	}
	return nativePolicyLaunchSettings(nativeBirthSourceBinding{Policy: p, PolicySHA256: physicalDigest(raw)})
}
