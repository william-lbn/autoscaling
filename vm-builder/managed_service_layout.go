package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

// The stock acpid uses /var/run for both its PID file and its socket.
// Install the conventional alias while the private image is writable. The
// target is the real tmpfs mounted by vminit, never another writable root.
func ensureSystemRunAlias(root string, owner uint32) error {
	if !filepath.IsAbs(root) || filepath.Clean(root) != root || root == "/" {
		return fmt.Errorf("invalid private Guest root")
	}
	for _, name := range []string{"var", "run"} {
		st, err := os.Lstat(filepath.Join(root, name))
		if err != nil {
			return err
		}
		meta, ok := st.Sys().(*syscall.Stat_t)
		if !st.IsDir() || !ok || meta.Uid != owner || st.Mode().Perm()&0022 != 0 {
			return fmt.Errorf("unsafe Guest runtime directory: %s", name)
		}
	}
	link := filepath.Join(root, "var", "run")
	st, err := os.Lstat(link)
	if os.IsNotExist(err) {
		return os.Symlink("../run", link)
	}
	if err != nil {
		return err
	}
	meta, ok := st.Sys().(*syscall.Stat_t)
	if st.Mode()&os.ModeSymlink == 0 || !ok || meta.Uid != owner {
		return fmt.Errorf("conflicting Guest /var/run")
	}
	target, err := os.Readlink(link)
	if err != nil || (target != "../run" && target != "/run") {
		return fmt.Errorf("unexpected Guest runtime alias")
	}
	return nil
}

// The trusted controller starts chronyd as root. Keep its root checks and
// pass the existing managed account for the daemon's own privilege drop.
// Do not copy the broker's non-root -U option into this launch path.
func managedClockLaunch(service string) (string, error) {
	role, err := resourceguard.NormalSystemOrdinaryV2RolePlan("clock")
	if err != nil {
		return "", err
	}
	if role.User == "" || strings.Trim(role.User, "abcdefghijklmnopqrstuvwxyz0123456789_-") != "" ||
		role.UID == 0 || role.GID == 0 || strings.Join(role.PrivatePaths, " ") != "/run/chrony /var/lib/chrony /var/log/chrony" {
		return "", fmt.Errorf("invalid managed clock identity or directory plan")
	}
	const entry = " clock) exec /neonvm/bin/chronyd -n -f /neonvm/config/chrony.conf -l /var/log/chrony/chrony.log ;;"
	const checked = `/neonvm/bin/dsga-resource-guard check-system-service "$1"`
	if service != scriptTrustedControllerResourceService || strings.Count(service, entry) != 1 || strings.Count(service, checked) != 1 || strings.Index(service, checked) > strings.Index(service, entry) {
		return "", fmt.Errorf("managed clock requires the original guarded launcher")
	}
	// /run is replaced at boot. Only these exact leaves are writable by
	// the clock. No recursive operations or changes to the mount parents.
	launch := fmt.Sprintf(` clock)
    bb=/neonvm/bin/busybox
    clock_user=%s
    clock_owner=%d:%d
    fail_clock() { printf 'DSGA clock startup: stage=%%s code=1\n' "$1" >&2; exit 1; }
    [ "$("$bb" id -u "$clock_user"):$("$bb" id -g "$clock_user")" = "$clock_owner" ] || fail_clock identity
    if [ ! -e /run/chrony ] && [ ! -L /run/chrony ]; then
        "$bb" mkdir -m 0700 /run/chrony || fail_clock mkdir
    fi
    for dir in %s; do
        [ -d "$dir" ] && [ ! -L "$dir" ] && [ "$("$bb" readlink -f "$dir")" = "$dir" ] || fail_clock directory
        case "$("$bb" stat -c '%%u:%%g:%%a' "$dir")" in
            "$clock_owner:700") ;;
            0:0:755|0:0:700)
                "$bb" chmod 0700 "$dir" && "$bb" chown "$clock_owner" "$dir" || fail_clock ownership ;;
            *) fail_clock owner ;;
        esac
    done
    exec /neonvm/bin/chronyd -u "$clock_user" -n -f /neonvm/config/chrony.conf -l /var/log/chrony/chrony.log ;;`, role.User, role.UID, role.GID, strings.Join(role.PrivatePaths, " "))
	return strings.Replace(service, entry, launch, 1), nil
}

// Prepare the service namespace before sealing the image. The need for
// /var/run follows the service launcher, independent of the physical kernel.
// Only vminit mounts /run. Never create a PID file or socket at build time.
func prepareManagedServiceRuntime(root string, plan normalBuildPlan, controls, owner uint32) error {
	if controls == 1 {
		return nil
	}
	if controls != 2 {
		return fmt.Errorf("unsupported system service controls %d", controls)
	}
	if plan.ExecutionModel != resourceguard.TrustedControllerExecutionModel {
		return nil
	}
	return ensureSystemRunAlias(root, owner)
}
