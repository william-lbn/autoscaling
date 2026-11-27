//go:build linux

package hostbacking

import (
	"github.com/stretchr/testify/require"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestHostCommandAttachRejectsOrdinaryFilesWithoutMutation(t *testing.T) {
	g, args := commandFixture()
	base, err := os.CreateTemp(t.TempDir(), "base")
	require.NoError(t, err)
	defer base.Close()
	virtio, err := os.CreateTemp(t.TempDir(), "virtio")
	require.NoError(t, err)
	defer virtio.Close()
	b := &Backing{geometry: g, base: base, virtio: virtio}
	cmd := exec.Command("/usr/bin/qemu-system-x86_64", args...)
	saved := append([]string(nil), cmd.Args...)
	_, err = b.Attach(cmd)
	require.Error(t, err)
	require.Equal(t, saved, cmd.Args)
	require.Empty(t, cmd.ExtraFiles)
	require.NoError(t, base.Close())
	b.base = nil
	_, err = b.Attach(cmd)
	require.Error(t, err)
	require.Equal(t, saved, cmd.Args)
}
func TestHostCommandAttachRejectsDifferentExecutableAndStartedIdentity(t *testing.T) {
	g, args := commandFixture()
	b := &Backing{geometry: g}
	for _, path := range []string{"qemu-system-x86_64", "/usr/bin/cgexec", filepath.Join(t.TempDir(), "other")} {
		cmd := exec.Command(path, args...)
		_, err := b.Attach(cmd)
		require.Error(t, err)
	}
	cmd := exec.Command("/usr/bin/qemu-system-x86_64", args...)
	cmd.Process = &os.Process{Pid: 1}
	_, err := b.Attach(cmd)
	require.Error(t, err)
	cmd = exec.Command("/usr/bin/qemu-system-x86_64", args...)
	cmd.ExtraFiles = []*os.File{nil}
	_, err = b.Attach(cmd)
	require.Error(t, err)
}
