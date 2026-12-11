package bootprotocol

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestCompactHostBinding(t *testing.T) {
	challenge, memory := fixedGeometryFixture()
	policy := CompactBoot{ProtocolVersion: 1, MemoryBytes: 1 << 30, CPUMillicores: 500,
		KernelCoreKiB: 256 << 10, KernelSHA256: challenge.KernelBuildSHA256, PIDHardLimit: 301}
	online := json.RawMessage(`[{"vcpus-count":1,"qom-path":"/machine/unattached/device[0]"}]`)
	for _, quota := range []string{"50000 100000\n", "25000 50000"} {
		if err := policy.MatchHost(challenge, memory, online, quota); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct {
		name, topology, quota string
	}{
		{"hotplug capacity", `[{"vcpus-count":1,"qom-path":"/machine/unattached/device[0]"},{"vcpus-count":1}]`, "50000 100000"},
		{"not attached", `[{"vcpus-count":1}]`, "50000 100000"},
		{"unlimited", string(online), "max 100000"},
		{"duplicate QMP fields", `[{"vcpus-count":1,"vcpus-count":1,"qom-path":"/machine/unattached/device[0]"}]`, "50000 100000"},
		{"quota drift", string(online), "51000 100000"},
		{"arithmetic overflow", string(online), "18446744073709551615 18446744073709551615"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if err := policy.MatchHost(challenge, memory, json.RawMessage(tc.topology), tc.quota); err == nil {
				t.Fatal("accepted changed original CPU admission")
			}
		})
	}
	challenge.KernelBuildSHA256 = strings.Repeat("cd", 32)
	if policy.MatchHost(challenge, memory, online, "50000 100000") == nil {
		t.Fatal("accepted different kernel artifact")
	}
}

func TestCompactTaskBudgetProtocol(t *testing.T) {
	c, _ := fixedGeometryFixture()
	p := CompactBoot{ProtocolVersion: 2, KernelSHA256: c.KernelBuildSHA256, MemoryBytes: 1 << 30,
		CPUMillicores: 500, KernelCoreKiB: 192 << 10, PIDHardLimit: 4096, ConcurrentTaskLimit: 300}
	if p.Validate() != nil || p.ValidateKernelCommandLine("kernelcore=196608K neonvm.pid_max_limit=4096 "+CompactMemoryAccountingArg) != nil {
		t.Fatal("fixed v2 source rejected")
	}
	for _, change := range []func(*CompactBoot){
		func(p *CompactBoot) { p.ProtocolVersion = 1 },
		func(p *CompactBoot) { p.PIDHardLimit = 301 },
		func(p *CompactBoot) { p.ConcurrentTaskLimit = 0 },
		func(p *CompactBoot) { p.ConcurrentTaskLimit = 299 },
		func(p *CompactBoot) { p.ConcurrentTaskLimit = 301 },
	} {
		mixed := p
		change(&mixed)
		if mixed.Validate() == nil {
			t.Fatalf("mixed or unqualified policy accepted: %+v", mixed)
		}
	}
}

func TestCompactGuestZoneBinding(t *testing.T) {
	const release = "6.12.26-neon-dsga-compact-fixed-v1"
	challenge, _ := fixedGeometryFixture()
	policy := CompactBoot{ProtocolVersion: 1, MemoryBytes: 1 << 30, CPUMillicores: 500,
		KernelCoreKiB: 256 << 10, KernelSHA256: challenge.KernelBuildSHA256, PIDHardLimit: 301}
	base := "kernelcore=262144K neonvm.pid_max_limit=301 " + CompactMemoryAccountingArg
	for _, cmdline := range []string{"console=ttyS0 " + base, base + " console=ttyS0"} {
		if err := policy.MatchGuestZones(release, policy.KernelSHA256, cmdline, 4096, 66304, 185259, 1030402048); err != nil {
			t.Fatal(err)
		}
	}
	for _, cmdline := range []string{
		"console=ttyS0", "kernelcore=256M", "kernelcore=262144K kernelcore=262144K",
		"kernelcore=262144K movablecore=765M", "kernelcore=262144K movable-node", "-- kernelcore=262144K",
		"kernelcore=262144K neonvm.pid_max_limit=512", "kernelcore=262144K neonvm.pid_max_limit=301 neonvm.pid-max-limit=301",
		base + " memhp-default-state=online", base + " " + CompactMemoryAccountingArg,
		strings.Replace(base, CompactMemoryAccountingArg, "cgroup.memory=nokmem", 1),
		strings.Replace(base, CompactMemoryAccountingArg, "", 1),
	} {
		if policy.MatchGuestZones(release, policy.KernelSHA256, cmdline, 4096, 66304, 185259, 1030402048) == nil {
			t.Fatalf("accepted changed zone args %q", cmdline)
		}
	}
	if policy.MatchGuestZones(release, policy.KernelSHA256, base, 4096, 251563, 0, 1030402048) == nil {
		t.Fatal("accepted missing original movable zone")
	}
}
