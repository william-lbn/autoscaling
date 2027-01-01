//go:build linux

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func managedServiceRoot(t *testing.T) string {
	t.Helper()
	root := t.TempDir()
	for _, d := range []string{"run", "var"} {
		if err := os.Mkdir(filepath.Join(root, d), 0755); err != nil {
			t.Fatal(err)
		}
	}
	return root
}
func TestServiceLayoutRunAlias(t *testing.T) {
	root := managedServiceRoot(t)
	for i := 0; i < 2; i++ {
		if err := ensureSystemRunAlias(root, uint32(os.Geteuid())); err != nil {
			t.Fatal(err)
		}
		if name, err := filepath.EvalSymlinks(filepath.Join(root, "var/run")); err != nil || name != filepath.Join(root, "run") {
			t.Fatal(name, err)
		}
	}
}
func TestServiceLayoutRejectsConflicts(t *testing.T) {
	for _, target := range []string{"file", "dir", "../../run", "../tmp", "/tmp", "../run/../run"} {
		root := managedServiceRoot(t)
		path := filepath.Join(root, "var/run")
		var err error
		switch target {
		case "file":
			err = os.WriteFile(path, []byte("preserve"), 0600)
		case "dir":
			err = os.Mkdir(path, 0700)
		default:
			err = os.Symlink(target, path)
		}
		if err != nil {
			t.Fatal(err)
		}
		before, err := os.Lstat(path)
		if err != nil {
			t.Fatal(err)
		}
		if ensureSystemRunAlias(root, uint32(os.Geteuid())) == nil {
			t.Fatalf("accepted %q", target)
		}
		if after, err := os.Lstat(path); err != nil || !os.SameFile(before, after) {
			t.Fatal("conflict modified")
		}
	}
}
func TestServiceLayoutRejectsParents(t *testing.T) {
	for _, name := range []string{"run", "var"} {
		root := managedServiceRoot(t)
		p := filepath.Join(root, name)
		if err := os.Chmod(p, 0777); err != nil {
			t.Fatal(err)
		}
		if ensureSystemRunAlias(root, uint32(os.Geteuid())) == nil {
			t.Fatal("writable parent")
		}
		if err := os.Remove(p); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(t.TempDir(), p); err != nil {
			t.Fatal(err)
		}
		if ensureSystemRunAlias(root, uint32(os.Geteuid())) == nil {
			t.Fatal("noncanonical parent")
		}
	}
}
func TestServiceLayoutClockRole(t *testing.T) {
	src := compactStartupScript(scriptTrustedControllerResourceService, true)
	s, err := controllerStartupScript(scriptTrustedControllerResourceService, true, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	role, err := resourceguard.NormalSystemOrdinaryV2RolePlan("clock")
	if err != nil {
		t.Fatal(err)
	}
	ordered := []string{"compact_guard_check \"$1\" check-system-service", "clock_user=" + role.User,
		fmt.Sprintf("clock_owner=%d:%d", role.UID, role.GID), "fail_clock identity", "mkdir -m 0700 /run/chrony",
		"for dir in " + strings.Join(role.PrivatePaths, " "), "fail_clock directory", "fail_clock ownership",
		"exec /neonvm/bin/chronyd -u \"$clock_user\" -n -f /neonvm/config/chrony.conf -l /var/log/chrony/chrony.log ;;"}
	rest := s
	for _, fragment := range ordered {
		pos := strings.Index(rest, fragment)
		if pos < 0 || strings.Count(s, fragment) != 1 {
			t.Fatalf("missing, duplicated or reordered %q", fragment)
		}
		rest = rest[pos+len(fragment):]
	}
	for _, bad := range []string{"chronyd -U", "chown -R", "chmod -R", "chmod 0777", "sleep "} {
		if strings.Contains(s, bad) && !strings.Contains(src, bad) {
			t.Fatal(bad)
		}
	}
	if !strings.HasPrefix(s, src[:strings.Index(src, " clock) exec")]) ||
		!strings.HasSuffix(s, src[strings.Index(src, " daemon) exec"):]) {
		t.Fatal("other service modified")
	}
}
func TestServiceLayoutClockDrift(t *testing.T) {
	src := scriptTrustedControllerResourceService
	for _, bad := range []string{compactStartupScript(src, true), src + src,
		strings.Replace(src, "chronyd -n", "chronyd -U -n", 1),
		strings.ReplaceAll(src, "check-system-service", "missing")} {
		if _, err := managedClockLaunch(bad); err == nil {
			t.Fatal("unsafe command")
		}
	}
}

func TestControllerClockSharedContract(t *testing.T) {
	original := scriptTrustedControllerResourceService
	standard, err := controllerStartupScript(original, true, 2, false)
	if err != nil {
		t.Fatal(err)
	}
	compact, err := controllerStartupScript(original, true, 2, true)
	if err != nil {
		t.Fatal(err)
	}
	if compactStartupScript(standard, true) != compact || strings.Contains(standard, compactStartupGate) {
		t.Fatal("clock service depends on kernel profile")
	}
	role, err := resourceguard.NormalSystemOrdinaryV2RolePlan("clock")
	if err != nil {
		t.Fatal(err)
	}
	marker := " clock)\n"
	first := strings.Index(standard, marker)
	if first <= 0 || !strings.HasPrefix(original, standard[:first]) || !strings.HasSuffix(standard, original[strings.Index(original, " daemon) exec"):]) {
		t.Fatal("changed unowned service")
	}
	rest := standard
	for _, want := range []string{`/neonvm/bin/dsga-resource-guard check-system-service "$1"`, marker, "clock_user=" + role.User,
		fmt.Sprintf("clock_owner=%d:%d", role.UID, role.GID), "fail_clock identity", "mkdir -m 0700 /run/chrony",
		"for dir in " + strings.Join(role.PrivatePaths, " "), "fail_clock directory", "fail_clock owner ;;",
		`exec /neonvm/bin/chronyd -u "$clock_user" -n`} {
		i := strings.Index(rest, want)
		if i < 0 || strings.Count(standard, want) != 1 {
			t.Fatalf("missing or repeated %q", want)
		}
		rest = rest[i+len(want):]
	}
	t.Logf("controller_launcher_sha256=%x", sha256.Sum256([]byte(standard)))
}

func TestControllerClockLeavesUnmanagedRoles(t *testing.T) {
	s := scriptTrustedControllerResourceService
	if got, err := controllerStartupScript(s, true, 1, false); err != nil || got != s {
		t.Fatal("changed legacy controls")
	}
	original := normalTrustedComputeScript(normalBuildPlan{})
	for _, compact := range []bool{false, true} {
		want := original
		if compact {
			want = compactStartupScript(original, false)
		}
		if got, err := controllerStartupScript(original, false, 2, compact); err != nil || got != want {
			t.Fatal("changed compute launcher")
		}
	}
	if err := prepareControllerStartup(t.TempDir(), normalBuildPlan{}, 2, false); err != nil {
		t.Fatal(err)
	}
}

func TestControllerClockRejectsAlteredSource(t *testing.T) {
	for _, compact := range []bool{false, true} {
		for _, s := range []string{"", scriptTrustedControllerResourceService + "\n", strings.Replace(scriptTrustedControllerResourceService, "check-system-service", "changed", 1)} {
			if _, err := controllerStartupScript(s, true, 2, compact); err == nil {
				t.Fatal("unexpected launcher accepted")
			}
		}
		if _, err := controllerStartupScript(scriptTrustedControllerResourceService, true, 0, compact); err == nil {
			t.Fatal("unexpected controls")
		}
	}
}
