//go:build linux

package resourceguard

import (
	"strings"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

func TestCompactStaticPIDUsesOriginalReadonlyCapWithoutHotplugPolicy(t *testing.T) {
	policy := bootprotocol.CompactBoot{
		ProtocolVersion: 1, MemoryBytes: 1 << 30, CPUMillicores: 500,
		KernelCoreKiB: 192 << 10, KernelSHA256: strings.Repeat("a", 64), PIDHardLimit: 301,
	}
	args, err := policy.KernelArguments()
	if err != nil {
		t.Fatal(err)
	}
	cmdline := "console=ttyS1 " + strings.Join(args, " ")
	if err := matchCompactKernelPIDBoot(policy, cmdline, 301, 301); err != nil {
		t.Fatalf("static Guest did not accept its original read-only and current PID cap: %v", err)
	}
	if err := physicalPIDCappedBootPolicy(cmdline, 301); err == nil {
		t.Fatal("the dynamic Guest unexpectedly accepted a boot command without its MOVABLE policy")
	}
	tests := []struct {
		name    string
		command string
		hard    uint32
		current uint64
	}{
		{"dynamic flag", cmdline + " memhp_default_state=online_movable", 301, 301},
		{"duplicate PID cap", cmdline + " neonvm.pid_max_limit=301", 301, 301},
		{"changed read-only cap", cmdline, 302, 302},
		{"changed current cap", cmdline, 301, 300},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			if err := matchCompactKernelPIDBoot(policy, test.command, test.hard, test.current); err == nil {
				t.Fatal("the Compact Guest accepted a different boot or PID cap")
			}
		})
	}
}
