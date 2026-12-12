//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestMigrationObservationRecordFromRunnerWriter(t *testing.T) {
	e, _, a := setupEngine(t)
	path := filepath.Join(e.dir, "state.json")
	for _, version := range []uint32{1, 2} {
		original := readFixtureRecord(t, e)
		original.ProtocolVersion = version
		original.Floor = a.Owner
		original.LeaseUID = a.LeaseUID
		writeFixtureRecord(t, e, original)
		raw, err := os.ReadFile(path)
		require.NoError(t, err)
		s, err := lockOriginalMigrationObservation(context.Background(), e.dir)
		require.NoError(t, err)
		got, observed, err := migrationObservationRecord(s)
		s.close()
		require.NoError(t, err)
		require.Equal(t, &original, got)
		require.Equal(t, raw, observed)
		after, err := os.ReadFile(path)
		require.NoError(t, err)
		require.Equal(t, raw, after)
	}
}

func TestMigrationObservationRecordRejectsCorruptionWithoutRepair(t *testing.T) {
	e, _, _ := setupEngine(t)
	path := filepath.Join(e.dir, "state.json")
	raw, err := os.ReadFile(path)
	require.NoError(t, err)
	for name, bad := range map[string][]byte{
		"truncated":        raw[:len(raw)-1],
		"oversize":         bytes.Repeat([]byte(" "), 65537),
		"noncanonical":     append(bytes.Clone(raw), '\n'),
		"unknown":          bytes.Replace(raw, []byte("{"), []byte(`{"extra":1,`), 1),
		"duplicate":        bytes.Replace(raw, []byte("{"), []byte(`{"protocol_version":1,`), 1),
		"invalid_sequence": bytes.Replace(raw, []byte(`"sequence":"1"`), []byte(`"sequence":"0"`), 1),
		"missing":          bytes.Replace(raw, []byte(`"pending":null,`), nil, 1),
	} {
		t.Run(name, func(t *testing.T) {
			require.NotEqual(t, raw, bad)
			require.NoError(t, os.WriteFile(path, bad, 0600))
			s, err := lockOriginalMigrationObservation(context.Background(), e.dir)
			require.NoError(t, err)
			defer s.close()
			got, out, err := migrationObservationRecord(s)
			require.Error(t, err)
			require.Nil(t, got)
			require.Nil(t, out)
			unchanged, err := os.ReadFile(path)
			require.NoError(t, err)
			require.Equal(t, bad, unchanged)
		})
	}
}
