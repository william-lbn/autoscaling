//go:build linux

package vmguard

import (
	"context"
	"encoding/json"
	"os/exec"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

func TestCompactOriginalFixedQEMUArguments(t *testing.T) {
	id := Identity{VMUID: "compact-vm", Incarnation: strings.Repeat("ab", 16), RunnerPodUID: "compact-runner",
		RunnerBootID: strings.Repeat("cd", 16), NodeUID: "compact-node",
		MinimumBytes: 1 << 30, MaximumBytes: 1 << 30, BlockBytes: VirtioBlockBytes}
	policy := bootprotocol.CompactBoot{ProtocolVersion: 1, MemoryBytes: 1 << 30, CPUMillicores: 500,
		KernelCoreKiB: 192 << 10, KernelSHA256: strings.Repeat("ab", 32), PIDHardLimit: 301}
	const qemu = "/usr/bin/qemu-system-x86_64"
	mode := &InitialBootstrapMode{FixedMemory: true, OriginalBaseBytes: policy.MemoryBytes}
	runner := &Runner{birth: Birth{Identity: id, InitialMode: mode}}
	channel := []string{"-chardev", "socket,id=dsga_boot,path=/vm/dsga-runner/active/" + initialBootSocketName + ",server=on,wait=off",
		"-device", "virtio-serial-pci,id=dsga_boot_bus",
		"-device", "virtserialport,bus=dsga_boot_bus.0,chardev=dsga_boot,name=" + initialBootPortName}
	valid := append([]string{qemu, "-monitor", "none", "-m", "size=1024M", "-S", "-smp",
		"cpus=1,maxcpus=1,sockets=1,cores=1,threads=1",
		"-append", "console=ttyS0 kernelcore=196608K neonvm.pid_max_limit=301 " + bootprotocol.CompactMemoryAccountingArg}, channel...)
	cmd := &exec.Cmd{Path: qemu, Args: valid}
	if err := validateInitialBootLaunch(cmd, runner, channel); err != nil {
		t.Fatalf("shared pre-Start validation rejected original fixed argv: %v", err)
	}
	if executable, err := compactInitialBootArgv(cmd, id, policy); executable != qemu || err != nil {
		t.Fatalf("original fixed arguments: %s %v", executable, err)
	}
	for _, extra := range [][]string{{"-serial", "mon:stdio"}, {"-device", "virtio-balloon-pci"}, channel} {
		drift := &exec.Cmd{Path: qemu, Args: append(append([]string(nil), valid...), extra...)}
		if err := validateInitialBootLaunch(drift, runner, channel); err == nil {
			t.Fatalf("fixed startup opened a shared boot channel fence: %v", extra)
		}
	}
	withoutStop := append(append([]string(nil), valid[:5]...), valid[6:]...)
	if _, err := compactInitialBootArgv(&exec.Cmd{Path: qemu, Args: withoutStop}, id, policy); err == nil {
		t.Fatal("accepted original Compact Guest with no prelaunch stop")
	}
	for _, extra := range [][]string{
		{"-S"},
		{"-S=on"},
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

func TestCompactGuestResumeRequiresPrelaunchAndNeverReplays(t *testing.T) {
	for _, tc := range []struct {
		name, status string
		loseReply    bool
		want         []string
		failed       bool
	}{
		{"prelaunch", `{"status":"prelaunch","running":false}`, false, []string{"query-status", "cont"}, false},
		{"already-running", `{"status":"running","running":true}`, false, []string{"query-status"}, true},
		{"ambiguous", `{"status":"prelaunch"}`, false, []string{"query-status"}, true},
		{"not-original-prelaunch", `{"status":"paused","running":false}`, false, []string{"query-status"}, true},
		{"lost-resume-ack", `{"status":"prelaunch","running":false}`, true, []string{"query-status", "cont"}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			q := &nativeQMP{timeout: time.Second}
			var calls []string
			fake := &initialQMPBoundaryConn{replyFor: func(command string) json.RawMessage {
				calls = append(calls, command)
				if command == "query-status" {
					return json.RawMessage(tc.status)
				}
				if tc.loseReply {
					return nil
				}
				return json.RawMessage(`{}`)
			}}
			ctx := withInitialQMPIO(context.Background(), q)
			err := compactGuestResume(ctx, q, initialQMPBoundaryConnection(fake))
			if (err != nil) != tc.failed || !reflect.DeepEqual(calls, tc.want) {
				t.Fatalf("QMP calls %v, error %v", calls, err)
			}
		})
	}
}

func TestCompactHostCPUInventoryDigestSurvivesOriginalWAL(t *testing.T) {
	const wire = `[{"props": {"core-id": 0, "thread-id": 0, "socket-id": 0}, "vcpus-count": 1, "qom-path": "/machine/unattached/device[0]", "type": "max-x86_64-cpu"}]`
	stable, err := compactCPUInventory(json.RawMessage(wire))
	if err != nil || initialBootSHA(stable) == initialBootSHA([]byte(wire)) {
		t.Fatalf("fixture should model QMP whitespace in a live reply: %v", err)
	}
	before := compactInitialHostObservation{CPUs: stable, Hardware: initialBootHardware{CPUInventorySHA256: initialBootSHA(stable)}}
	var restored compactInitialHostObservation
	if err := json.Unmarshal(initialBootCanonicalEvidence(before), &restored); err != nil {
		t.Fatal(err)
	}
	if restored.Hardware.CPUInventorySHA256 != initialBootSHA(restored.CPUs) {
		t.Fatal("CPU inventory digest changed after Host WAL serialization")
	}
	changed, err := compactCPUInventory(json.RawMessage(strings.Replace(wire, `"vcpus-count": 1`, `"vcpus-count": 2`, 1)))
	if err != nil || initialBootSHA(changed) == restored.Hardware.CPUInventorySHA256 {
		t.Fatal("a changed CPU inventory shared the original digest")
	}
	if _, err := compactCPUInventory(json.RawMessage(`[{"duplicate":1,"duplicate":2}]`)); err == nil {
		t.Fatal("ambiguous CPU reply was normalized")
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
