//go:build linux

package vmguard

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

func TestCompactOriginalFixedQEMUArguments(t *testing.T) {
	id := Identity{VMUID: "compact-vm", Incarnation: strings.Repeat("ab", 16), RunnerPodUID: "compact-runner",
		RunnerBootID: strings.Repeat("cd", 16), NodeUID: "compact-node",
		MinimumBytes: 1 << 30, MaximumBytes: 1 << 30, BlockBytes: VirtioBlockBytes}
	policy := bootprotocol.CompactBoot{ProtocolVersion: 1, MemoryBytes: 1 << 30, CPUMillicores: 500,
		KernelCoreKiB: 192 << 10, KernelSHA256: strings.Repeat("ab", 32), PIDHardLimit: 301}
	const qemu = "/usr/bin/qemu-system-x86_64"
	valid := []string{qemu, "-m", "size=1024M", "-smp", "cpus=1,maxcpus=1,sockets=1,cores=1,threads=1",
		"-append", "console=ttyS0 kernelcore=196608K neonvm.pid_max_limit=301"}
	cmd := &exec.Cmd{Path: qemu, Args: valid}
	if executable, err := compactInitialBootArgv(cmd, id, policy); executable != qemu || err != nil {
		t.Fatalf("original fixed arguments: %s %v", executable, err)
	}
	for _, extra := range [][]string{
		{"-m", "size=1024M,slots=1,maxmem=1024M"},
		{"-m=size=1024M"},
		{"-numa", "node"},
		{"-object", "memory-backend-ram,id=hidden,size=1G"},
		{"-device", "virtio-balloon-pci"},
		{"-smp", "cpus=1,maxcpus=8"},
	} {
		changed := &exec.Cmd{Path: qemu, Args: append(append([]string(nil), valid...), extra...)}
		if _, err := compactInitialBootArgv(changed, id, policy); err == nil {
			t.Fatalf("accepted alternative Compact resource input: %v", extra)
		}
	}
}

func TestCompactOriginalCPUCgroupInputs(t *testing.T) {
	if got, err := compactCgroupPath("0::/kubepods/runner\n"); got != "/kubepods/runner" || err != nil {
		t.Fatalf("original cgroup: %q %v", got, err)
	}
	for _, bad := range []string{"0::/kubepods/../other", "1:cpu:/kubepods\n0::/runner", "0::relative", "0:://runner", "0::/runner\x00"} {
		if _, err := compactCgroupPath(bad); err == nil {
			t.Fatalf("accepted malformed cgroup: %q", bad)
		}
	}
	for _, good := range []string{"50000 100000", "75000 100000", "25000 50000", "max 100000"} {
		if !compactAncestorHasCPU(good, 500) {
			t.Fatalf("rejected original 500m ancestor: %q", good)
		}
	}
	for _, bad := range []string{"49999 100000", "0 100000", "50000 0", "50000", "max something", "18446744073709551615 100000"} {
		if compactAncestorHasCPU(bad, 500) {
			t.Fatalf("accepted unavailable 500m ancestor: %q", bad)
		}
	}
}
