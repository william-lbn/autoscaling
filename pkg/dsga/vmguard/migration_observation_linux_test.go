//go:build linux

package vmguard

import (
	"context"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestMigrationObservationLockNeverCreatesOrRepairs(t *testing.T) {
	for _, mode := range []string{"missing", "symlink", "directory", "shared-mode", "existing", "contended"} {
		t.Run(mode, func(t *testing.T) {
			dir := t.TempDir()
			require.NoError(t, os.Chmod(dir, 0700))
			name := filepath.Join(dir, "lock")
			switch mode {
			case "symlink":
				require.NoError(t, os.Symlink("missing-target", name))
			case "directory":
				require.NoError(t, os.Mkdir(name, 0700))
			case "shared-mode":
				require.NoError(t, os.WriteFile(name, []byte("unchanged"), 0644))
				// 运行进程可能继承077；必须显式设置共享mode才能真正覆盖拒绝门。
				require.NoError(t, os.Chmod(name, 0644))
				actual, statErr := os.Stat(name)
				require.NoError(t, statErr)
				require.Equal(t, os.FileMode(0644), actual.Mode().Perm())
			case "existing", "contended":
				require.NoError(t, os.WriteFile(name, []byte("unchanged"), 0600))
			}
			before, err := os.ReadDir(dir)
			require.NoError(t, err)
			var held int
			if mode == "contended" {
				held, err = unix.Open(name, unix.O_RDONLY|unix.O_CLOEXEC, 0)
				require.NoError(t, err)
				defer unix.Close(held)
				require.NoError(t, unix.Flock(held, unix.LOCK_EX|unix.LOCK_NB))
			}
			ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
			defer cancel()
			s, err := lockOriginalMigrationObservation(ctx, dir)
			if mode == "existing" {
				require.NoError(t, err)
				require.NotNil(t, s)
				s.close()
				raw, err := os.ReadFile(name)
				require.NoError(t, err)
				require.Equal(t, "unchanged", string(raw))
			} else {
				require.Error(t, err)
				require.Nil(t, s)
			}
			after, err := os.ReadDir(dir)
			require.NoError(t, err)
			require.Equal(t, len(before), len(after))
			_, err = os.Stat(filepath.Join(dir, "state.json"))
			require.True(t, os.IsNotExist(err))
		})
	}
}
func TestMigrationObservationActualCommandAndFullModelRemainExact(t *testing.T) {
	args := []string{"/usr/bin/qemu", "-machine", "q35", "-cpu", "max"}
	raw, err := json.Marshal([]any{args[0], args})
	require.NoError(t, err)
	source := initialBootSource{QEMUPath: args[0], CommandSHA256: SourceDigest(raw)}
	machine, cpu, err := migrationCommandArguments([]byte(strings.Join(args, "\x00")+"\x00"), source)
	require.NoError(t, err)
	require.Equal(t, "q35", machine)
	require.Equal(t, "max", cpu)
	_, _, err = migrationCommandArguments([]byte(strings.Join(append(args, "-cpu", "host"), "\x00")+"\x00"), source)
	require.Error(t, err)
	a, err := migrationModelDigest([]byte(`{"model":{"name":"max","props":{"b":true,"a":18446744073709551615}}}`), "max")
	require.NoError(t, err)
	b, err := migrationModelDigest([]byte(`{"model":{"props":{"a":18446744073709551615,"b":true},"name":"max"}}`), "max")
	require.NoError(t, err)
	require.Equal(t, a, b, "CPU property order/64-bit integer must remain exact")
	_, err = migrationModelDigest([]byte(`{"model":{"name":"host","props":{"a":true}}}`), "max")
	require.Error(t, err)
	_, err = migrationModelDigest([]byte(`{"model":{"name":"max","props":{"a":true,"a":false}}}`), "max")
	require.Error(t, err)
}
func TestMigrationObservationRequiresOriginalLiveLifecycleAndCanonicalChallenge(t *testing.T) {
	var runner *Runner
	_, err := runner.ObserveMigrationExecution(context.Background(), strings.Repeat("a", 32))
	require.Error(t, err)
	_, err = (&Runner{}).ObserveMigrationExecution(context.Background(), "bad")
	require.Error(t, err)
	_, _, err = migrationQMPStatus([]byte(`{"running":true,"status":"running"}`))
	require.Error(t, err)
	status, running, err := migrationQMPStatus([]byte(`{"running":false,"status":"postmigrate","singlestep":false}`))
	require.NoError(t, err)
	require.Equal(t, "postmigrate", status)
	require.False(t, running)
}
