package main

import (
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"testing"
)

func TestCapturePreservesPrivateReceipt(t *testing.T) {
	dest := filepath.Join(t.TempDir(), "capture.json")
	sha, err := persist(dest, map[string]int{"a": 1})
	require.NoError(t, err)
	require.Len(t, sha, 64)
	info, err := os.Stat(dest)
	require.NoError(t, err)
	require.Zero(t, info.Mode().Perm()&0077)
	_, err = persist(dest, map[string]int{"other": 1})
	require.Error(t, err)
	raw, err := os.ReadFile(dest)
	require.NoError(t, err)
	require.JSONEq(t, `{"a":1}`, string(raw))
}
func TestCaptureContractStrictShape(t *testing.T) {
	for _, raw := range []string{`{"typo":true}`, `{}{}`, `{"target":{"other":"value"}}`} {
		var v contract
		require.Error(t, decode([]byte(raw), &v))
	}
}
