//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// TEST_ONLY合同模型；WAL与fsync/inode测试不产生真实Host/Guest物理资格。
func hostBackingFilesystem3Projection() normalFilesystemOriginIntent {
	in := normalFilesystemMemory2TestProjection()
	m := *in.Memory
	h := hostBackingGuestOriginConfirmedReference{ProtocolVersion: 1, OriginalRoot: m.OriginalRoot, GuestBootID: m.GuestBootID, RuntimeDocumentSHA256: m.RuntimeDocumentSHA256, ResourceSourceSHA256: m.ResourceSourceSHA256, InitialWALFamily: normalInitialWALFamilyKernelPrepV2, InitialWAL: m.InitialWAL, Files: m.Files, SHA256: m.SHA256}
	in.ProtocolVersion = 3
	in.Scope = normalFilesystemOriginScopeV3
	in.Memory = nil
	in.HostBackingMemory = &h
	return in
}
func TestHostBackingGuestFS3HasIndependentReferenceAndLegacyBytes(t *testing.T) {
	old := normalFilesystemMemory2TestProjection()
	before, e := json.Marshal(old)
	require.NoError(t, e)
	in := hostBackingFilesystem3Projection()
	require.NoError(t, normalFilesystemValidateMemoryReference(in))
	ref := normalFilesystemReferenceFromIntent(in, "intent", "complete")
	require.EqualValues(t, 3, ref.ProtocolVersion)
	require.NoError(t, normalFilesystemValidateReferenceVersion(ref))
	family, e := normalFilesystemInitialFamilyFromIntentMemory(in)
	require.NoError(t, e)
	require.Equal(t, normalInitialWALFamilyKernelPrepV2, family)
	binding, e := normalFilesystemGuestMemoryBindingFromIntent(in)
	require.NoError(t, e)
	require.Equal(t, in.System.RootConsumer, binding.OriginalRoot)
	require.Equal(t, in.HostBackingMemory.InitialWAL, binding.InitialWAL)
	raw, e := json.Marshal(in)
	require.NoError(t, e)
	require.Contains(t, string(raw), `"original_confirmed_host_backing_memory":`)
	require.NotContains(t, string(raw), `"original_confirmed_memory":`)
	after, e := json.Marshal(old)
	require.NoError(t, e)
	require.Equal(t, before, after)
	require.NotContains(t, string(after), "host_backing")
}
func TestHostBackingGuestFS3RejectsMixedOrForeignOriginal(t *testing.T) {
	cases := map[string]func(*normalFilesystemOriginIntent){
		"no-host":   func(in *normalFilesystemOriginIntent) { in.HostBackingMemory = nil },
		"old-scope": func(in *normalFilesystemOriginIntent) { in.Scope = normalFilesystemOriginScopeV2 },
		"old-version": func(in *normalFilesystemOriginIntent) {
			in.ProtocolVersion = 2
			in.Scope = normalFilesystemOriginScopeV2
		},
		"mixed-memory": func(in *normalFilesystemOriginIntent) { in.Memory = normalFilesystemMemory2TestProjection().Memory },
		"root":         func(in *normalFilesystemOriginIntent) { in.HostBackingMemory.OriginalRoot.PID++ },
		"boot": func(in *normalFilesystemOriginIntent) {
			in.HostBackingMemory.GuestBootID = "22222222-2222-2222-2222-222222222222"
		},
		"runtime": func(in *normalFilesystemOriginIntent) {
			in.HostBackingMemory.RuntimeDocumentSHA256 = strings.Repeat("b", 64)
		},
		"initial-family": func(in *normalFilesystemOriginIntent) { in.HostBackingMemory.InitialWALFamily = "" },
		"lock":           func(in *normalFilesystemOriginIntent) { in.HostBackingMemory.InitialWAL.LockInode++ },
		"initial-wal": func(in *normalFilesystemOriginIntent) {
			in.HostBackingMemory.InitialWAL.SHA256[7] = strings.Repeat("b", 64)
		},
		"host-commit": func(in *normalFilesystemOriginIntent) { in.HostBackingMemory.SHA256[2] = "" },
	}
	for name, mutate := range cases {
		t.Run(name, func(t *testing.T) {
			in := hostBackingFilesystem3Projection()
			mutate(&in)
			require.Error(t, normalFilesystemValidateMemoryReference(in))
			_, e := normalFilesystemGuestMemoryBindingFromIntent(in)
			require.Error(t, e)
		})
	}
}
func TestHostBackingGuestFS3RequiresExactThirteenDurableFiles(t *testing.T) {
	in := hostBackingFilesystem3Projection()
	key := normalFilesystemOriginWitnessKey{Guard: &Guard{}, HostBackingMemory: *in.HostBackingMemory}
	initial, e := normalInitialWALFiles(normalInitialWALFamilyKernelPrepV2)
	require.NoError(t, e)
	expected := append(append([]string(nil), initial[:]...), normalFilesystemOriginIntentName, normalFilesystemOriginCompleteName)
	host := hostBackingGuestConfirmedFiles()
	expected = append(expected, host[:]...)
	require.Len(t, expected, 13)
	var seen []string
	got, e := normalFilesystemConfirmPrefix(context.Background(), func(name string) error { seen = append(seen, name); return nil }, func() (normalFilesystemOriginWitnessKey, error) { return key, nil })
	require.NoError(t, e)
	require.Equal(t, key, got)
	require.Equal(t, expected, seen)
	for failAt := range expected {
		t.Run(fmt.Sprintf("sync-%d", failAt), func(t *testing.T) {
			calls := 0
			_, e := normalFilesystemConfirmPrefix(context.Background(), func(string) error {
				calls++
				if calls == failAt+1 {
					return errors.New("TEST_ONLY actual sync failure")
				}
				return nil
			}, func() (normalFilesystemOriginWitnessKey, error) { return key, nil })
			require.Error(t, e)
			require.Equal(t, failAt+1, calls)
			_, exists := normalFilesystemOriginWitnesses.Load(key)
			require.False(t, exists)
		})
	}
	calls := 0
	_, e = normalFilesystemConfirmPrefix(context.Background(), func(string) error { return nil }, func() (normalFilesystemOriginWitnessKey, error) {
		calls++
		out := key
		if calls > 1 {
			out.HostBackingMemory.Files[2].Inode++
		}
		return out, nil
	})
	require.Error(t, e)
	key.Memory = *normalFilesystemMemory2TestProjection().Memory
	calls = 0
	_, e = normalFilesystemConfirmPrefix(context.Background(), func(string) error { calls++; return nil }, func() (normalFilesystemOriginWitnessKey, error) { return key, nil })
	require.Error(t, e)
	require.Zero(t, calls)
}
func TestHostBackingGuestCannotAdoptNormalHistoryOrRawReference(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	s, e := lockState(context.Background(), dir)
	require.NoError(t, e)
	defer s.close()
	require.NoError(t, hostBackingGuestRejectNormalHistoryLocked(s))
	require.NoError(t, normalMemoryRejectHostBackingHistoryLocked(s))
	require.NoError(t, s.createPhysicalFile(normalMemoryGuestIntentFile, []byte(`{"TEST_ONLY":true}`)))
	require.ErrorIs(t, hostBackingGuestRejectNormalHistoryLocked(s), ErrUnknown)
	require.NoError(t, os.Remove(filepath.Join(dir, normalMemoryGuestIntentFile)))
	require.NoError(t, s.createPhysicalFile(hostBackingGuestIntentFile, []byte(`{"TEST_ONLY":true}`)))
	require.ErrorIs(t, normalMemoryRejectHostBackingHistoryLocked(s), ErrUnknown)
	g := &Guard{}
	_, e = g.hostBackingGuestOriginalConfirmedSourceLocked(context.Background(), s)
	require.ErrorIs(t, e, ErrUnknown)
	_, e = g.bindHostBackingGuestBrokerConsumerLocked(context.Background(), s, nil, nil)
	require.ErrorIs(t, e, ErrUnknown)
	in := hostBackingFilesystem3Projection()
	require.NoError(t, normalFilesystemValidateMemoryReference(in))
	_, e = g.hostBackingGuestOriginalConfirmedSourceLocked(context.Background(), s)
	require.ErrorIs(t, e, ErrUnknown)
	for _, name := range []string{hostBackingGuestCompleteFile, hostBackingGuestCommitFile} {
		_, e = os.Stat(filepath.Join(dir, name))
		require.True(t, os.IsNotExist(e), "read-only failure wrote %s", name)
	}
}
