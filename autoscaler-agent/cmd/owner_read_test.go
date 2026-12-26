package main

import (
	"bytes"
	"context"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestOwnerReadRequiresOriginalIdentityAndDigest(t *testing.T) {
	args := []string{"owner-read", "vm-uid", "compute-1", "3", "18446744073709551615", strings.Repeat("a", 64)}
	target, ok := ownerReadTarget(args)
	require.True(t, ok)
	require.Equal(t, ^uint64(0), uint64(target.Owner.OwnerEpoch))
	require.Equal(t, args[5], target.JournalSHA256)
	require.Equal(t, args[1], target.Owner.Instance.VMUID)
	require.Equal(t, args[2], target.Owner.Instance.ComputeInstanceID)
	require.EqualValues(t, 3, target.Owner.Instance.PGBootID)
	for i, bad := range [][]string{
		{"state", "resource_state", "reopen_service", "--help"},
		{"", "line\nbreak"}, {"", "a b"}, {"0", "+3", "03", "-1"}, {"0", "1.5", "18446744073709551616"},
		{"", strings.Repeat("a", 63), strings.Repeat("A", 64), strings.Repeat("z", 64)},
	} {
		for _, s := range bad {
			altered := append([]string(nil), args...)
			altered[i] = s
			_, ok = ownerReadTarget(altered)
			require.False(t, ok)
		}
	}
}

func TestOwnerReadRejectsExtraInputBeforeAgentStartup(t *testing.T) {
	t.Setenv("CONFIG_PATH", "")
	args := []string{"owner-read", "vm", "compute", "3", "1", strings.Repeat("a", 64)}
	var out bytes.Buffer
	for _, bad := range [][]string{nil, args[:5], append(args, "--socket=/private"), append(args, "reopen_service")} {
		require.True(t, strings.HasPrefix(runOwnerRead(context.Background(), bad, &out), "usage:"))
	}
	require.Equal(t, "owner_read_environment", runOwnerRead(context.Background(), args, &out))
	require.Empty(t, out.String())
}
