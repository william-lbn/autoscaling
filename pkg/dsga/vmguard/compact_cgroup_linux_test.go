//go:build linux

package vmguard

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/sys/unix"
)

func TestCompactCPUHostLeafResolvesPrivateRootAndChecksProcessDomain(t *testing.T) {
	uid := "f2252bfc-c7c8-47db-ad42-787686c6127c"
	container := "containerd://" + strings.Repeat("a", 64)
	leaves, err := OriginalRunnerCPUHostLeaves(uid, container, "Guaranteed")
	if err != nil || len(leaves) != 2 {
		t.Fatalf("original Host leaves: %v, %v", leaves, err)
	}
	tree := t.TempDir()
	// Only the cgroupfs candidate exists. A real cgroup v2 host root does
	// not have its own cpu.max. The leaf and its ancestors are authoritative.
	leaf := filepath.Join(tree, strings.TrimPrefix(leaves[1], "/"))
	if err := os.MkdirAll(leaf, 0700); err != nil {
		t.Fatal(err)
	}
	write := func(directory, name, data string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(directory, name), []byte(data), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(leaf, "cgroup.type", "domain\n")
	write(leaf, "cgroup.procs", "12\n42\n")
	write(leaf, "cpu.max", "50000 100000\n")
	write(filepath.Dir(leaf), "cpu.max", "50000 100000\n")
	write(filepath.Join(tree, "kubepods"), "cpu.max", "max 100000\n")
	root, err := unix.Open(tree, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		t.Fatal(err)
	}
	defer unix.Close(root)
	path, group, identity, err := compactCPUHostLeaf(root, leaves, 12, 42)
	if err != nil || path != leaves[1] || identity.Ino == 0 {
		t.Fatalf("could not resolve original Host leaf: %q %#v %v", path, identity, err)
	}
	defer unix.Close(group)
	quota, err := readCompactCPUHierarchy(root, group, path, 500)
	if err != nil || quota != "50000 100000" {
		t.Fatalf("could not read original Host quota: %q %v", quota, err)
	}
	write(filepath.Dir(leaf), "cpu.max", "49000 100000\n")
	if _, err := readCompactCPUHierarchy(root, group, path, 500); err == nil {
		t.Fatal("accepted restrictive Host ancestor")
	}
	write(leaf, "cgroup.procs", "12\n142\n")
	if _, other, _, err := compactCPUHostLeaf(root, leaves, 12, 42); err == nil {
		unix.Close(other)
		t.Fatal("accepted a leaf without the original QEMU")
	}
	write(leaf, "cgroup.procs", "12\n42\n")
	write(leaf, "cgroup.type", "domain threaded\n")
	if _, other, _, err := compactCPUHostLeaf(root, leaves, 12, 42); err == nil {
		unix.Close(other)
		t.Fatal("accepted a threaded CPU leaf as a whole QEMU process domain")
	}
	if _, other, _, err := compactCPUHostLeaf(root, []string{"/"}, 12, 42); err == nil {
		unix.Close(other)
		t.Fatal("accepted the host hierarchy root as the private namespace leaf")
	}
}
