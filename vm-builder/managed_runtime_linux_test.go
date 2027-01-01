//go:build linux

package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func TestManagedRuntimeMatchesServiceModel(t *testing.T) {
	root := managedServiceRoot(t)
	owner := uint32(os.Geteuid())
	plan := normalBuildPlan{ExecutionModel: resourceguard.TrustedControllerExecutionModel}
	if err := prepareManagedServiceRuntime(root, plan, 1, owner); err != nil {
		t.Fatal(err)
	}
	if err := prepareManagedServiceRuntime(root, normalBuildPlan{}, 2, owner); err != nil {
		t.Fatal(err)
	}
	if err := prepareManagedServiceRuntime(root, plan, 0, owner); err == nil {
		t.Fatal("accepted unknown control version")
	}
	if _, err := os.Lstat(filepath.Join(root, "var/run")); !os.IsNotExist(err) {
		t.Fatal("unexpected alias", err)
	}
	if err := prepareManagedServiceRuntime(root, plan, 2, owner); err != nil {
		t.Fatal(err)
	}
	if target, err := os.Readlink(filepath.Join(root, "var/run")); err != nil || target != "../run" {
		t.Fatal(target, err)
	}
}

func TestManagedRuntimeSurvivesRunMount(t *testing.T) {
	root := managedServiceRoot(t)
	plan := normalBuildPlan{ExecutionModel: resourceguard.TrustedControllerExecutionModel}
	owner := uint32(os.Geteuid())
	if err := prepareManagedServiceRuntime(root, plan, 2, owner); err != nil {
		t.Fatal(err)
	}
	// The directory inode changes when vminit installs tmpfs. Check the
	// relative link still resolves through the replacement with no devices.
	run := filepath.Join(root, "run")
	if err := os.Rename(run, run+".old"); err != nil {
		t.Fatal(err)
	}
	if err := os.Mkdir(run, 0755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"acpid.socket", "acpid.pid"} {
		target, err := filepath.EvalSymlinks(filepath.Join(root, "var/run"))
		if err != nil || filepath.Join(target, name) != filepath.Join(run, name) {
			t.Fatal(target, err)
		}
	}
	if entries, err := os.ReadDir(run); err != nil || len(entries) != 0 {
		t.Fatal("unexpected runtime content", err)
	}
}

func TestManagedRuntimeRejectsConflicts(t *testing.T) {
	root := managedServiceRoot(t)
	plan := normalBuildPlan{ExecutionModel: resourceguard.TrustedControllerExecutionModel}
	owner := uint32(os.Geteuid())
	if err := prepareManagedServiceRuntime(root, plan, 2, owner+1); err == nil {
		t.Fatal("accepted mismatched owner")
	}
	link := filepath.Join(root, "var/run")
	if err := os.Symlink("../tmp", link); err != nil {
		t.Fatal(err)
	}
	if err := prepareManagedServiceRuntime(root, plan, 2, owner); err == nil {
		t.Fatal("unsafe alias accepted")
	}
	if target, err := os.Readlink(link); err != nil || target != "../tmp" {
		t.Fatal("conflicting link overwritten", err)
	}
}
