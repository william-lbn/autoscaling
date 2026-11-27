//go:build linux

package hostbacking

import (
	"encoding/json"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"strings"
	"testing"
)

func ramBlockModelText() string {
	return "              Block Name    PSize              Offset               Used              Total                HVA  RO\n" +
		"              other-base    2 MiB  0x0000000000000000 0x0000000000200000 0x0000000000200000 0x0000000010000000  rw\n" +
		"    /objects/other-virtio    2 MiB  0x0000000000200000 0x0000000000200000 0x0000000000200000 0x0000000020000000  rw\n"
}
func TestRAMBlockSchemaUsesActualNamesAndExactIntegers(t *testing.T) {
	for _, mode := range []string{"valid", "header", "duplicate", "fraction", "unknown-unit", "range", "overflow", "noncanonical", "empty-name", "extra-field", "oversize"} {
		t.Run(mode, func(t *testing.T) {
			text := ramBlockModelText()
			switch mode {
			case "header":
				text = strings.Replace(text, "Block Name", "RAM Name", 1)
			case "duplicate":
				text = strings.Replace(text, "/objects/other-virtio", "other-base", 1)
			case "fraction":
				text = strings.Replace(text, "2 MiB", "2.5 MiB", 1)
			case "unknown-unit":
				text = strings.Replace(text, "MiB", "MB", 1)
			case "range":
				text = strings.Replace(text, "0x0000000000200000 0x0000000000200000", "0x0000000000400000 0x0000000000200000", 1)
			case "overflow":
				text = strings.Replace(text, "0x0000000010000000", "0xffffffffffffffff", 1)
			case "noncanonical":
				text = strings.Replace(text, "0x0000000010000000", "0x10000000", 1)
			case "empty-name":
				text = strings.Replace(text, "other-base", "", 1)
			case "oversize":
				text = strings.Repeat(text, 200)
			}
			value := map[string]any{"human-readable-text": text}
			if mode == "extra-field" {
				value["trusted"] = true
			}
			raw, err := json.Marshal(value)
			require.NoError(t, err)
			blocks, err := DecodeRAMBlocks(raw)
			if mode == "valid" {
				require.NoError(t, err)
				require.Len(t, blocks, 2)
				require.Equal(t, "other-base", blocks[0].RegionID)
				require.Equal(t, "/objects/other-virtio", blocks[1].RegionID)
				require.EqualValues(t, 0x10000000, blocks[0].HostAddress)
			} else {
				require.Error(t, err)
			}
		})
	}
}
func TestRAMBlockAddressRequiresSameOriginalHugeFileVMA(t *testing.T) {
	file := FileIdentity{Device: unix.Mkdev(0, 17), Inode: 95, SizeBytes: 2 << 20, PageSizeBytes: 2 << 20}
	text := hugeSMAP(file)
	_, err := inspectMappingsForAddress([]byte(text), file, 0x10000000)
	require.NoError(t, err)
	for _, address := range []uint64{0x20000000, 0xffffffffffffffff} {
		_, err = inspectMappingsForAddress([]byte(text), file, address)
		require.Error(t, err)
	}
	other := file
	other.Inode++
	_, err = inspectMappingsForAddress([]byte(text), other, 0x10000000)
	require.Error(t, err)
	// 旧无地址检查入口仍只证明该原inode的完整Huge映射，不增授RAMBlock身份。
	old, err := inspectMappings([]byte(text), file)
	require.NoError(t, err)
	require.EqualValues(t, 2<<20, old.MappedBytes)
}
