package migrationprofile

import (
	"github.com/stretchr/testify/require"
	"os"
	"testing"
)

// 固定真实QEMU只读捕获的模型展开数据，不是当前vCPU或两Node迁移资格。
func TestRecordedFixedQEMUNamedExpansionPreservesAll456Properties(t *testing.T) {
	raw, err := os.ReadFile("testdata/qemu-8.1.5-tcg-qemu64-full.json")
	require.NoError(t, err)
	require.Equal(t, "74ea4727aca49ce09b2c8188db3b8ca992879fc72c883d265a0d42b8f05d5374", ContentSHA256(raw))
	got, err := ExpandedCPUModelSHA256("qemu64", raw)
	require.NoError(t, err)
	require.Equal(t, "ef7cfd1535429b7b1fae4f585689a850392bcb5bc8a0ee51cda57559c31c945c", got)
}
