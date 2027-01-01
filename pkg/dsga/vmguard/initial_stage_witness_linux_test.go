//go:build linux

package vmguard

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func completedJournalForWitness(t *testing.T, n int) (*lockedState, string, []byte) {
	t.Helper()
	s, dir := initialBootTestState(t)
	ref, err := initialBootFreeze(s, initialBootModelSource(t))
	require.NoError(t, err)
	for i := 1; i < n; i++ {
		ref, err = initialBootAppend(s, ref, json.RawMessage("{}"))
		require.NoError(t, err)
	}
	tail, err := initialBootReadFile(s, initialBootFile(n-1))
	require.NoError(t, err)
	return s, dir, tail
}

func TestStageWitnessKeepsIndependentTailAndMode(t *testing.T) {
	for _, n := range []int{2, len(initialBootStages)} {
		s, _, tail := completedJournalForWitness(t, n)
		var w initialStageWitness
		bad := bytes.Clone(tail)
		bad[0] ^= 1
		require.Error(t, w.confirm(s, n, bad))
		require.Nil(t, w.files)
		require.NoError(t, w.confirm(s, n, tail))
		require.NoError(t, w.confirm(s, n, tail))
		tail[0] ^= 1
		require.Error(t, w.confirm(s, n, tail))
		tail[0] ^= 1
		require.Error(t, w.confirm(s, n-1, tail))
		require.NoError(t, w.confirm(s, n, tail))
		other, _, otherTail := completedJournalForWitness(t, n)
		require.Error(t, w.confirm(other, n, tail))
		require.Error(t, w.confirm(other, n, otherTail))
	}
}
func TestStageWitnessReadsBytesAfterSuccessfulMatch(t *testing.T) {
	n := len(initialBootStages)
	s, dir, tail := completedJournalForWitness(t, n)
	var w initialStageWitness
	require.NoError(t, w.confirm(s, n, tail))
	for i := range initialBootStages {
		p := filepath.Join(dir, initialBootFile(i))
		info, err := os.Stat(p)
		require.NoError(t, err)
		original, err := os.ReadFile(p)
		require.NoError(t, err)
		require.NoError(t, os.Chmod(p, 0600))
		altered := bytes.Clone(original)
		altered[len(altered)/2] ^= 1
		require.NoError(t, os.WriteFile(p, altered, 0600))
		require.NoError(t, os.Chmod(p, info.Mode().Perm()))
		require.NoError(t, os.Chtimes(p, time.Now(), info.ModTime()))
		require.Error(t, w.confirm(s, n, tail))
		require.NoError(t, os.Chmod(p, 0600))
		require.NoError(t, os.WriteFile(p, original, 0600))
		require.NoError(t, os.Chmod(p, info.Mode().Perm()))
		require.NoError(t, w.confirm(s, n, tail))
	}
}
func TestStageWitnessRejectsForeignExtraMissingOrLinkedFile(t *testing.T) {
	s, dir, tail := completedJournalForWitness(t, 2)
	var w initialStageWitness
	require.NoError(t, w.confirm(s, 2, tail))
	for _, name := range []string{initialBootFile(2), initialBootFile(len(initialBootStages) - 1), "initial-boot-v2-extra.json"} {
		p := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(p, tail, 0600))
		require.Error(t, w.confirm(s, 2, tail))
		require.NoError(t, os.Remove(p))
	}
	p := filepath.Join(dir, initialBootFile(0))
	require.NoError(t, os.Rename(p, p+".old"))
	require.Error(t, w.confirm(s, 2, tail))
	parked := filepath.Join(dir, "stage-backup")
	require.NoError(t, os.Rename(p+".old", parked))
	require.Error(t, w.confirm(s, 2, tail))
	require.NoError(t, os.Symlink(parked, p))
	require.Error(t, w.confirm(s, 2, tail))
	require.Error(t, w.confirm(nil, 2, tail))
}
