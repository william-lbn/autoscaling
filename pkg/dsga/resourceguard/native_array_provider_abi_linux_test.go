//go:build linux

package resourceguard

import (
	"encoding/binary"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"testing"
)

func providerELFFixture() []byte {
	b := make([]byte, 1024)
	o := binary.LittleEndian
	copy(b, "\x7fELF\x02\x01\x01")
	o.PutUint16(b[16:], 2)
	o.PutUint16(b[18:], 62)
	o.PutUint32(b[20:], 1)
	o.PutUint64(b[32:], 64)
	o.PutUint64(b[40:], 512)
	o.PutUint16(b[52:], 64)
	o.PutUint16(b[54:], 56)
	o.PutUint16(b[56:], 1)
	o.PutUint16(b[58:], 64)
	o.PutUint16(b[60:], 3)
	o.PutUint16(b[62:], 1)
	p := b[64:]
	o.PutUint32(p, 1)
	o.PutUint32(p[4:], 4)
	o.PutUint64(p[16:], 0x400000)
	o.PutUint64(p[32:], 1024)
	o.PutUint64(p[40:], 1024)
	o.PutUint64(p[48:], 4096)
	names := []byte("\x00.shstrtab\x00" + nativeArrayProviderABISection + "\x00")
	copy(b[256:], names)
	s := b[576:]
	o.PutUint32(s, 1)
	o.PutUint32(s[4:], 3)
	o.PutUint64(s[24:], 256)
	o.PutUint64(s[32:], uint64(len(names)))
	o.PutUint64(s[48:], 1)
	s = b[640:]
	o.PutUint32(s, 11)
	o.PutUint32(s[4:], 1)
	o.PutUint64(s[8:], 2)
	o.PutUint64(s[16:], 0x400180)
	o.PutUint64(s[24:], 384)
	o.PutUint64(s[32:], 4)
	o.PutUint64(s[48:], 4)
	o.PutUint32(b[384:], 1)
	return b
}

func TestNativeArrayProviderActualELFData(t *testing.T) {
	cases := []struct {
		name   string
		change func([]byte)
		want   uint32
		bad    bool
	}{
		{"readonly-abi1", func([]byte) {}, 1, false},
		{"legacy-name-absent", func(b []byte) { b[267] = 'X' }, 0, false},
		{"version-text-is-not-ABI", func(b []byte) { b[267] = 'X'; copy(b[800:], "DsgRegionProviderAPIVersion=1") }, 0, false},
		{"writable-section", func(b []byte) { binary.LittleEndian.PutUint64(b[648:], 3) }, 0, true},
		{"compressed-section", func(b []byte) { binary.LittleEndian.PutUint64(b[648:], 0x802) }, 0, true},
		{"writable-load", func(b []byte) { binary.LittleEndian.PutUint32(b[68:], 6) }, 0, true},
		{"wrong-load-address", func(b []byte) { binary.LittleEndian.PutUint64(b[656:], 0x400184) }, 0, true},
		{"unknown-version", func(b []byte) { binary.LittleEndian.PutUint32(b[384:], 2) }, 0, true},
		{"wrong-size", func(b []byte) { binary.LittleEndian.PutUint64(b[672:], 8) }, 0, true},
		{"invalid-name-offset", func(b []byte) { binary.LittleEndian.PutUint32(b[640:], 65536) }, 0, true},
		{"overlapping-load-page", func(b []byte) { binary.LittleEndian.PutUint16(b[56:], 2); copy(b[120:176], b[64:120]) }, 0, true},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			b := providerELFFixture()
			tc.change(b)
			path := filepath.Join(t.TempDir(), "postgres")
			require.NoError(t, os.WriteFile(path, b, 0600))
			f, e := os.Open(path)
			require.NoError(t, e)
			defer f.Close()
			v, e := nativeArrayProviderELFABI(f)
			if tc.bad {
				require.Error(t, e)
			} else {
				require.NoError(t, e)
				require.Equal(t, tc.want, v)
			}
		})
	}
}
func TestNativeArrayProviderFinalPostgresSettings(t *testing.T) {
	original := []string{"-c", "dynamic_shared_buffers_provider=hugetlb"}
	got, err := nativeArrayProviderPostgresArgs(NativeArrayProviderPolicy{}, 1000, 0, original)
	require.NoError(t, err)
	require.Equal(t, original, got)
	got, err = nativeArrayProviderPostgresArgs(NativeArrayProviderPolicy{}, 1000, 1, original)
	require.NoError(t, err)
	require.Equal(t, []string{"-c", "dynamic_shared_buffers_provider=normal", "-c", "dynamic_shared_buffers_huge_page_size=2048kB"}, got[len(original):])
	require.Equal(t, "dynamic_shared_buffers_provider=hugetlb", original[1])
	p := hugeArrayPolicyFixture()
	_, err = nativeArrayProviderPostgresArgs(p, 1000, 0, nil)
	require.Error(t, err)
	_, err = nativeArrayProviderPostgresArgs(p, 1001, 1, nil)
	require.Error(t, err)
	got, err = nativeArrayProviderPostgresArgs(p, 1000, 1, []string{"-D", "/data"})
	require.NoError(t, err)
	require.Equal(t, []string{"-D", "/data", "-c", "dynamic_shared_buffers_provider=hugetlb", "-c", "dynamic_shared_buffers_huge_page_size=2048kB", "-c", "huge_pages=off"}, got)
}
