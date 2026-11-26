//go:build linux

package resourceguard

import (
	"encoding/binary"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func helperABIFixture() []byte {
	b := providerELFFixture()
	names := []byte("\x00.shstrtab\x00.neon_dsga_array_helper_abi\x00")
	copy(b[256:], names)
	binary.LittleEndian.PutUint64(b[608:], uint64(len(names)))
	binary.LittleEndian.PutUint32(b[384:], 2)
	return b
}
func TestNativeArrayHelperReadOnlyABI2(t *testing.T) {
	for _, name := range []string{"readonly", "writable", "wrong-version", "legacy-absent"} {
		t.Run(name, func(t *testing.T) {
			b := helperABIFixture()
			switch name {
			case "writable":
				binary.LittleEndian.PutUint64(b[648:], 3)
			case "wrong-version":
				binary.LittleEndian.PutUint32(b[384:], 1)
			case "legacy-absent":
				b[267] = 'X'
			}
			path := filepath.Join(t.TempDir(), "helper")
			require.NoError(t, os.WriteFile(path, b, 0600))
			f, e := os.Open(path)
			require.NoError(t, e)
			defer f.Close()
			v, e := NativeArrayHelperELFABIVersion(f)
			if name == "writable" || name == "wrong-version" {
				require.Error(t, e)
			} else {
				require.NoError(t, e)
				if name == "readonly" {
					require.EqualValues(t, 2, v)
				} else {
					require.Zero(t, v)
				}
			}
		})
	}
}
func TestNativeArrayHelperActualStripABI2(t *testing.T) {
	raw := os.Getenv("NEON_TEST_ARRAY_HELPER_ABI_ELFS")
	if raw == "" {
		t.Skip("separate actual helper ELF inputs not supplied")
	}
	paths := strings.Split(raw, ";")
	require.Len(t, paths, 2)
	for _, path := range paths {
		f, e := os.Open(path)
		require.NoError(t, e)
		v, e := NativeArrayHelperELFABIVersion(f)
		require.NoError(t, e)
		require.EqualValues(t, 2, v)
		_, locked, e := arrayPopulateLockedImage(f)
		require.NoError(t, e)
		require.LessOrEqual(t, locked, uint64(128<<10))
		require.NoError(t, f.Close())
	}
}
