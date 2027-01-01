//go:build linux

package main

import (
	"crypto/sha256"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

func TestCompactStartupOriginalLaunchers(t *testing.T) {
	if os.Geteuid() != 0 {
		t.Skip("image assembly runs as root")
	}
	raw, err := os.ReadFile("testdata/compact-startup-plan.json")
	if err != nil {
		t.Fatal(err)
	}
	plan, err := decodeNormalBuildPlan(raw)
	if err != nil {
		t.Fatal(err)
	}
	root := t.TempDir()
	for _, name := range []string{"var", "run"} {
		if err := os.Mkdir(filepath.Join(root, name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	dir := filepath.Join(root, "neonvm", "bin")
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	for _, original := range []struct{ name, data, sha string }{
		{"dsga-resource-service", scriptTrustedControllerResourceService, "febccd1a6f4feb9502fcb931de81a6a583aa482282fddd02f3e13d68b9f0ef3d"},
		{"vmstart", normalTrustedComputeScript(plan), "a7db35ddfcb8927d24000dc33ec8d4a5522127853ab19bbf6f7e27797182f326"},
	} {
		if got := fmt.Sprintf("%x", sha256.Sum256([]byte(original.data))); got != original.sha {
			t.Fatalf("%s differs from original PG17/PG18: %s", original.name, got)
		}
		if err := os.WriteFile(filepath.Join(dir, original.name), []byte(original.data), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(filepath.Join(dir, original.name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	for attempt := 0; attempt < 2; attempt++ {
		if err := prepareControllerStartup(root, plan, 2, true); err != nil {
			t.Fatal(err)
		}
	}
	for _, name := range []string{"dsga-resource-service", "vmstart"} {
		path := filepath.Join(dir, name)
		data, err := os.ReadFile(path)
		if err != nil || !strings.Contains(string(data), compactStartupGate) {
			t.Fatalf("missing gate in %s", name)
		}
		if info, err := os.Stat(path); err != nil || info.Mode().Perm() != 0755 {
			t.Fatalf("wrong mode for %s", name)
		}
	}
	if err := os.WriteFile(filepath.Join(dir, "vmstart"), []byte("changed"), 0755); err != nil {
		t.Fatal(err)
	}
	if err := prepareControllerStartup(root, plan, 2, true); err == nil {
		t.Fatal("accepted different launcher")
	}
}

func TestCompactStartupShortChecks(t *testing.T) {
	root := t.TempDir()
	guard := filepath.Join(root, "probe")
	if err := os.WriteFile(guard, []byte("#!/bin/sh\nset -eu\n[ ! -e /proc/self/fd/8 ]\nmkdir \"$PROBE/active\" || exit 33\nsleep .08\nrmdir \"$PROBE/active\"\nexit \"$1\"\n"), 0755); err != nil {
		t.Fatal(err)
	}
	script := strings.NewReplacer("/run/neon-dsga/", root+"/", "/neonvm/bin/busybox flock", "flock", "/neonvm/bin/dsga-resource-guard", guard).Replace(compactStartupGate)
	// Children reach the same file lock through independent shell processes.
	procs := make([]*exec.Cmd, 11)
	for i := range procs {
		procs[i] = exec.Command("/bin/sh", "-ec", script+"\ncompact_guard_check test 0")
		procs[i].Env = append(os.Environ(), "PROBE="+root)
		if err := procs[i].Start(); err != nil {
			t.Fatal(err)
		}
	}
	for _, proc := range procs {
		if err := proc.Wait(); err != nil {
			t.Fatal(err)
		}
	}
	cmd := exec.Command("/bin/sh", "-ec", script+"\ncompact_guard_check failed 17")
	cmd.Env = append(os.Environ(), "PROBE="+root)
	output, err := cmd.CombinedOutput()
	if code, ok := err.(*exec.ExitError); !ok || code.ExitCode() != 17 || !strings.Contains(string(output), "phase=failed") {
		t.Fatalf("failed check: %v, %s", err, output)
	}
	service := compactStartupScript(scriptTrustedControllerResourceService, true)
	if strings.Count(service, "compact_guard_check \"$1\"") != 2 || !strings.Contains(service, "resource) exec /neonvm/bin/dsga-resource-guard serve") {
		t.Fatal("role startup or long-lived service changed")
	}
	compute := compactStartupScript(normalTrustedComputeScript(normalBuildPlan{}), false)
	if !strings.Contains(compute, "compact_guard_check vmstart check-guest") || !strings.Contains(compute, "/neonvm/bin/dsga-resource-guard wait-controller-ready") {
		t.Fatal("controller dependency would block Guard checks")
	}
}
