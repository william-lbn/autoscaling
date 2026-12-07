package main

import (
	"github.com/stretchr/testify/require"
	"os"
	"os/exec"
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

func TestCaptureReportsBoundedNativeFailure(t *testing.T) {
	for _, code := range []string{"runtime_inventory:cri_version_not_bound", retryableNodeReadCode, "cli_identity:source_access_denied"} {
		require.Equal(t, code, nativeReadFailure(&exec.ExitError{Stderr: []byte(code + "\n")}))
	}
	for _, stderr := range []string{"secret credentials\n", "capture:source_contract_failed\nsecret\n", "kernel_inventory:unknown"} {
		require.Equal(t, "capture:source_unavailable", nativeReadFailure(&exec.ExitError{Stderr: []byte(stderr)}))
	}
}
