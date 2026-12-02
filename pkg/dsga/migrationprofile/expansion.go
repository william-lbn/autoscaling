package migrationprofile

import (
	"bytes"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"strconv"
	"strings"
	"unicode/utf8"
)

const FullExpansionScope = "qemu-named-full-cpu-model-v1"
const MaxCPUExpansionBytes = 128 * 1024

type cpuExpansionModel struct {
	Name  string                     `json:"name"`
	Props map[string]json.RawMessage `json:"props"`
}

// ExpandedCPUModelSHA256只规范化固定QEMU对显式命名model的full expansion。
// 它不是当前vCPU实测CPUID，也不自证Node迁移资格；命令、实际Guest CPU、
// accelerator、机器和两Node独立证据仍须原执行器分别认证。
// 属性值限已支持的bool/string/精确整数，未知结构不被浮点化或丢字段。
func ExpandedCPUModelSHA256(requested string, raw []byte) (string, error) {
	if !cpuName.MatchString(requested) || strings.EqualFold(requested, "host") || strings.EqualFold(requested, "max") || strings.EqualFold(requested, "base") || !utf8.Valid(raw) {
		return "", fmt.Errorf("explicit portable requested CPU model required")
	}
	var value struct {
		Model cpuExpansionModel `json:"model"`
	}
	if err := control.UnmarshalObjectBounded(raw, &value, MaxCPUExpansionBytes, 4096); err != nil {
		return "", err
	}
	if !cpuName.MatchString(value.Model.Name) || len(value.Model.Props) == 0 || len(value.Model.Props) > 2048 {
		return "", fmt.Errorf("complete bounded QEMU full CPU model missing")
	}
	canonical := make(map[string]json.RawMessage, len(value.Model.Props))
	for name, property := range value.Model.Props {
		if !cpuName.MatchString(name) {
			return "", fmt.Errorf("unsupported CPU property name")
		}
		property = bytes.TrimSpace(property)
		if len(property) == 0 || len(property) > 2048 {
			return "", fmt.Errorf("CPU property is excessive or missing")
		}
		var normalized []byte
		switch property[0] {
		case '"':
			var v string
			if json.Unmarshal(property, &v) != nil || len(v) > 256 {
				return "", fmt.Errorf("unsupported CPU string property")
			}
			for _, r := range v {
				if r < 32 || r == 127 {
					return "", fmt.Errorf("control CPU string property")
				}
			}
			normalized, _ = json.Marshal(v)
		case 't', 'f':
			var v bool
			if json.Unmarshal(property, &v) != nil {
				return "", fmt.Errorf("invalid CPU boolean property")
			}
			normalized, _ = json.Marshal(v)
		default:
			text := string(property)
			if strings.HasPrefix(text, "-") {
				number, err := strconv.ParseInt(text, 10, 64)
				if err != nil || strconv.FormatInt(number, 10) != text {
					return "", fmt.Errorf("CPU property is not an exact signed integer")
				}
			} else {
				number, err := strconv.ParseUint(text, 10, 64)
				if err != nil || strconv.FormatUint(number, 10) != text {
					return "", fmt.Errorf("CPU property is not an exact unsigned integer")
				}
			}
			normalized = bytes.Clone(property)
		}
		canonical[name] = normalized
	}
	value.Model.Props = canonical
	body, err := json.Marshal(struct {
		ProtocolVersion uint32            `json:"protocol_version"`
		Scope           string            `json:"scope"`
		RequestedModel  string            `json:"requested_model"`
		Model           cpuExpansionModel `json:"model"`
	}{1, FullExpansionScope, requested, value.Model})
	if err != nil {
		return "", err
	}
	return ContentSHA256(body), nil
}
