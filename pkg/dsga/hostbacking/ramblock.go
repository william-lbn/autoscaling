package hostbacking

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
	"strconv"
	"strings"
)

// RegionID只能取固定QEMU8.1.5 x-query-ramblock实际返回的RAMBlock idstr。
// BackendID是另一QOM对象标识，绝不按相似名字、pc.ram或本字段反向猜测。
type RAMBlock struct {
	RegionID      string `json:"region_id"`
	PageSizeBytes uint64 `json:"page_size_bytes"`
	OffsetBytes   uint64 `json:"offset_bytes"`
	UsedBytes     uint64 `json:"used_bytes"`
	MaximumBytes  uint64 `json:"maximum_bytes"`
	HostAddress   uint64 `json:"host_address"`
	ReadOnly      bool   `json:"read_only"`
}
type RAMBlockBindings struct {
	Base   RAMBlock `json:"base"`
	Virtio RAMBlock `json:"virtio"`
}

func ramBlockHex(v string) (uint64, error) {
	n, err := strconv.ParseUint(strings.TrimPrefix(v, "0x"), 16, 64)
	if err != nil || v != fmt.Sprintf("0x%016x", n) {
		return 0, fmt.Errorf("noncanonical fixed QEMU RAMBlock integer")
	}
	return n, nil
}
func ramBlockPage(number, unit string) (uint64, error) {
	n, err := strconv.ParseUint(number, 10, 64)
	if err != nil || n == 0 || strconv.FormatUint(n, 10) != number {
		return 0, fmt.Errorf("inexact RAMBlock page")
	}
	scales := map[string]uint64{"B": 1, "KiB": 1 << 10, "MiB": 1 << 20, "GiB": 1 << 30}
	scale := scales[unit]
	if scale == 0 || n > math.MaxInt64/scale {
		return 0, fmt.Errorf("unknown RAMBlock page unit")
	}
	v := n * scale
	if v < 4096 || v&(v-1) != 0 {
		return 0, fmt.Errorf("unsupported RAMBlock page")
	}
	return v, nil
}
func DecodeRAMBlocks(raw json.RawMessage) ([]RAMBlock, error) {
	var value struct {
		Text string `json:"human-readable-text"`
	}
	if control.UnmarshalObjectBounded(raw, &value, 65536, 16) != nil || len(value.Text) == 0 || len(value.Text) > 60000 {
		return nil, fmt.Errorf("bounded fixed QEMU RAMBlock text required")
	}
	lines := strings.Split(strings.TrimSpace(value.Text), "\n")
	if len(lines) < 2 || len(lines) > 129 || strings.Join(strings.Fields(lines[0]), " ") != "Block Name PSize Offset Used Total HVA RO" {
		return nil, fmt.Errorf("unsupported fixed QEMU RAMBlock schema")
	}
	out := make([]RAMBlock, 0, len(lines)-1)
	seen := map[string]bool{}
	for _, line := range lines[1:] {
		f := strings.Fields(line)
		if len(f) != 8 || control.ValidateID(f[0], "actual RAMBlock region") != nil || seen[f[0]] {
			return nil, fmt.Errorf("ambiguous fixed QEMU RAMBlock row")
		}
		seen[f[0]] = true
		page, err := ramBlockPage(f[1], f[2])
		if err != nil {
			return nil, err
		}
		values := make([]uint64, 4)
		for i := range values {
			values[i], err = ramBlockHex(f[i+3])
			if err != nil {
				return nil, err
			}
		}
		if values[1] == 0 || values[1] > values[2] || values[2] > math.MaxInt64 || values[3] > math.MaxUint64-values[2] || (f[7] != "ro" && f[7] != "rw") {
			return nil, fmt.Errorf("inconsistent actual RAMBlock range")
		}
		out = append(out, RAMBlock{f[0], page, values[0], values[1], values[2], values[3], f[7] == "ro"})
	}
	return out, nil
}
