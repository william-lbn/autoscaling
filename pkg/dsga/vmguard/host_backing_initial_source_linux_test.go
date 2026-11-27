//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestHostBackingWALUsesFixedOriginalFilesWithoutReplacement(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	s, err := lockState(context.Background(), dir)
	require.NoError(t, err)
	defer s.close()
	raw := []byte(`{"original":"model-host-capture"}`)
	for _, name := range []string{hostBackingLaunchFile, hostBackingSourceFile, hostBackingReferenceFile, hostBackingAckFile, hostBackingCommitFile} {
		require.NoError(t, hostBackingWriteOnce(s, name, raw))
		id, err := hostBackingFileIdentity(s, name, raw)
		require.NoError(t, err)
		require.NoError(t, hostBackingWriteOnce(s, name, raw))
		again, err := hostBackingFileIdentity(s, name, raw)
		require.NoError(t, err)
		require.Equal(t, id, again)
		require.Error(t, hostBackingWriteOnce(s, name, []byte(`{"other":"replacement"}`)))
		actual, err := hostBackingReadFile(s, name)
		require.NoError(t, err)
		require.Equal(t, raw, actual)
	}
	for _, name := range []string{"../outside", "normal-memory-origin-host.reference.json", "initial-boot-v2-00.json", "host-backing-origin-future.json"} {
		require.Error(t, hostBackingWriteOnce(s, name, raw))
	}
	require.Error(t, hostBackingWriteOnce(s, hostBackingSourceFile, bytes.Repeat([]byte{'x'}, hostBackingWALMax+1)))
}
func TestHostBackingWALRejectsMissingSameBytesNewInodeAndSymlink(t *testing.T) {
	dir := t.TempDir()
	require.NoError(t, os.Chmod(dir, 0700))
	s, err := lockState(context.Background(), dir)
	require.NoError(t, err)
	defer s.close()
	raw := []byte(`{"capture":"original"}`)
	require.NoError(t, hostBackingWriteOnce(s, hostBackingSourceFile, raw))
	id, err := hostBackingFileIdentity(s, hostBackingSourceFile, raw)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "private-replacement.tmp"), raw, 0600))
	require.NoError(t, os.Rename(filepath.Join(dir, "private-replacement.tmp"), filepath.Join(dir, hostBackingSourceFile)))
	require.Error(t, hostBackingSyncExisting(s, hostBackingSourceFile, raw, id), "same bytes are not original durable inode")
	require.Error(t, hostBackingSyncExisting(s, hostBackingCommitFile, raw, id))
	_, err = os.Lstat(filepath.Join(dir, hostBackingCommitFile))
	require.True(t, os.IsNotExist(err), "readonly sync must not create missing history")
	outside := filepath.Join(t.TempDir(), "outside.json")
	require.NoError(t, os.WriteFile(outside, raw, 0600))
	require.NoError(t, os.Symlink(outside, filepath.Join(dir, hostBackingAckFile)))
	_, err = hostBackingReadFile(s, hostBackingAckFile)
	require.Error(t, err)
}
func TestHostBackingSource3GeometryCannotUpgradeNormal2(t *testing.T) {
	old := initialBootSource{ProtocolVersion: 2, Identity: geometryIdentityFixture(), OriginalBase: 256 << 20}
	normal := geometryInputFixture()
	normalValue, err := initialGeometryForSource(old, normal)
	require.NoError(t, err)
	huge := normal
	huge.Backends = bytes.ReplaceAll(huge.Backends, []byte(`"pc.ram"`), []byte(`"dsga-host-base"`))
	_, err = initialGeometryForSource(old, huge)
	require.Error(t, err)
	next := old
	next.ProtocolVersion = 3
	next.HostBackingLaunchSHA256 = strings.Repeat("ab", 32)
	hugeValue, err := initialGeometryForSource(next, huge)
	require.NoError(t, err)
	require.Equal(t, normalValue, hugeValue, "Host backing must not project Host normal into Guest maximum")
	_, err = initialGeometryForSource(next, normal)
	require.Error(t, err)
	next.HostBackingLaunchSHA256 = ""
	_, err = initialGeometryForSource(next, huge)
	require.Error(t, err)
	old.HostBackingLaunchSHA256 = strings.Repeat("ab", 32)
	_, err = initialGeometryForSource(old, normal)
	require.Error(t, err)
}
func TestHostBackingSource3KeepsOldSourceBytesAndRejectsMixedVersion(t *testing.T) {
	old := initialBootModelSource(t)
	raw, err := json.Marshal(old)
	require.NoError(t, err)
	require.NotContains(t, string(raw), "host_backing_launch_sha256")
	require.NoError(t, old.validate())
	next := old
	next.ProtocolVersion = 3
	next.HostBackingLaunchSHA256 = strings.Repeat("ab", 32)
	require.NoError(t, next.validate(), "syntax only, not opaque Host eligibility")
	next.ProtocolVersion = 2
	require.Error(t, next.validate())
	next.ProtocolVersion = 3
	next.HostBackingLaunchSHA256 = ""
	require.Error(t, next.validate())
}
