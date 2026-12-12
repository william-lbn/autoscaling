package bootprotocol

import (
	"encoding/json"
	"fmt"
	"math"
	"strconv"
	"strings"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// CompactMemoryAccountingArg keeps kernel, socket and BPF memory in the
// separately proven physical budget rather than the PG role cgroups.
const CompactMemoryAccountingArg = "cgroup.memory=nokmem,nosocket,nobpf"

// CompactBoot is part of the immutable Controller resource source. CPU
// bandwidth is a product entitlement and is independent of the one vCPU
// used to prove the compact kernel's IRQ and memory limits.
type CompactBoot struct {
	ProtocolVersion     uint32         `json:"protocol_version"`
	MemoryBytes         control.Uint64 `json:"memory_bytes"`
	CPUMillicores       uint32         `json:"cpu_millicores"`
	KernelCoreKiB       control.Uint64 `json:"kernel_core_kib"`
	KernelSHA256        string         `json:"kernel_sha256"`
	PIDHardLimit        uint32         `json:"pid_hard_limit"`
	ConcurrentTaskLimit uint32         `json:"concurrent_task_limit,omitempty"`
}

// v2 固定全 Guest 非零任务身份数。PID 编号按原 Linux 轮回，编号上限单独验证。
const CompactV2TaskLimit = 300
const CompactV2PIDNumberLimit = 4096

func (p CompactBoot) KernelRelease() string {
	if p.ProtocolVersion == 2 {
		return "6.12.26-neon-dsga-compact-fixed-v2"
	}
	return "6.12.26-neon-dsga-compact-fixed-v1"
}

func (p CompactBoot) Validate() error {
	switch p.ProtocolVersion {
	case 1:
		if p.PIDHardLimit < 301 || p.PIDHardLimit > 512 || p.ConcurrentTaskLimit != 0 {
			return fmt.Errorf("invalid compact v1 PID bound")
		}
	case 2:
		if p.PIDHardLimit != CompactV2PIDNumberLimit || p.ConcurrentTaskLimit != CompactV2TaskLimit {
			return fmt.Errorf("invalid compact v2 task or PID bound")
		}
	default:
		return fmt.Errorf("unsupported compact boot protocol")
	}
	if !digest(p.KernelSHA256) || p.CPUMillicores == 0 || p.CPUMillicores > 1000 ||
		p.KernelCoreKiB == 0 || p.KernelCoreKiB%4 != 0 || p.KernelCoreKiB >= p.MemoryBytes/1024 {
		return fmt.Errorf("invalid original compact kernel, CPU or zone policy")
	}
	_, err := InitialMemoryArguments(InitialMemoryFixed, uint64(p.MemoryBytes), uint64(p.MemoryBytes), uint64(p.MemoryBytes))
	return err
}

func (p *CompactBoot) UnmarshalJSON(raw []byte) error {
	type plain CompactBoot
	var v plain
	if err := control.UnmarshalObjectBounded(raw, &v, MaxFrameBytes, 32); err != nil {
		return err
	}
	next := CompactBoot(v)
	if err := next.Validate(); err != nil {
		return err
	}
	*p = next
	return nil
}

// MatchHost validates the fixed memory shape and the original Runner's
// one-vCPU topology and actual Linux cpu.max. The caller must capture all
// values under the same verified process, cgroup, QMP UUID and Host lease.
func (p CompactBoot) MatchHost(c InitialPrebootChallenge, memory FixedMemoryQMPInputs, hotpluggableCPUs json.RawMessage, cpuMax string) error {
	if p.Validate() != nil || c.KernelBuildSHA256 != p.KernelSHA256 || c.OriginalBase != p.MemoryBytes {
		return fmt.Errorf("original compact startup source differs")
	}
	if _, err := DecodeFixedMemoryGeometry(c, memory); err != nil {
		return err
	}
	var topology []struct {
		Count *uint32 `json:"vcpus-count"`
		Path  string  `json:"qom-path"`
	}
	if control.ValidateJSON(hotpluggableCPUs, MaxFrameBytes, 512) != nil ||
		json.Unmarshal(hotpluggableCPUs, &topology) != nil || len(topology) != 1 ||
		topology[0].Count == nil || *topology[0].Count != 1 || !strings.HasPrefix(topology[0].Path, "/machine/") {
		return fmt.Errorf("original compact QEMU requires exactly one attached vCPU and no addable CPU slot")
	}
	words := strings.Fields(cpuMax)
	if len(words) != 2 {
		return fmt.Errorf("original compact CPU cgroup lacks an exact quota and period")
	}
	quota, quotaErr := strconv.ParseUint(words[0], 10, 64)
	period, periodErr := strconv.ParseUint(words[1], 10, 64)
	if quotaErr != nil || periodErr != nil || quota == 0 || period == 0 ||
		quota > math.MaxUint64/1000 || period > math.MaxUint64/uint64(p.CPUMillicores) ||
		quota*1000 != period*uint64(p.CPUMillicores) {
		return fmt.Errorf("original compact CPU cgroup bandwidth differs from the frozen entitlement")
	}
	return nil
}

// MatchGuestZones checks an authenticated snapshot from the original Guest
// after interpreting its actual kernel command line and managed page zones.
// This proves a measured partition. The full Guard Outside budget still
// requires its separate terms, journal identity, and admission transaction.
func (p CompactBoot) MatchGuestZones(kernelRelease, kernelSHA, cmdline string, pageBytes, managedNonmovable, managedMovable, usableMemoryBytes uint64) error {
	if p.Validate() != nil || kernelRelease != p.KernelRelease() ||
		kernelSHA != p.KernelSHA256 || pageBytes != 4096 ||
		usableMemoryBytes == 0 || usableMemoryBytes > uint64(p.MemoryBytes) ||
		managedNonmovable == 0 || managedMovable == 0 ||
		managedNonmovable >= usableMemoryBytes/pageBytes ||
		managedMovable != usableMemoryBytes/pageBytes-managedNonmovable ||
		usableMemoryBytes%pageBytes != 0 {
		return fmt.Errorf("original compact Guest kernel or managed memory zones differ")
	}
	return p.ValidateKernelCommandLine(cmdline)
}

func (p CompactBoot) ValidateKernelCommandLine(cmdline string) error {
	if strings.ContainsAny(cmdline, "\x00\"'") {
		return fmt.Errorf("invalid original compact policy or kernel command line")
	}
	frozen, err := p.KernelArguments()
	if err != nil {
		return err
	}
	var seenCore, seenPID, seenAccounting bool
	for _, token := range strings.Fields(cmdline) {
		if token == "--" {
			return fmt.Errorf("compact boot contains an init argument separator")
		}
		key, _, _ := strings.Cut(token, "=")
		switch strings.ReplaceAll(key, "-", "_") {
		case "kernelcore":
			if seenCore || token != frozen[0] {
				return fmt.Errorf("original compact kernelcore conflicts with the frozen policy")
			}
			seenCore = true
		case "neonvm.pid_max_limit":
			if seenPID || token != frozen[1] {
				return fmt.Errorf("original compact hard PID conflicts with the frozen policy")
			}
			seenPID = true
		case "cgroup.memory":
			if seenAccounting || token != CompactMemoryAccountingArg {
				return fmt.Errorf("original compact kernel accounting differs from the frozen policy")
			}
			seenAccounting = true
		case "movablecore", "movable_node", "memory_hotplug.online_policy", "memory_hotplug.auto_movable_ratio", "memhp_default_state":
			return fmt.Errorf("compact boot contains a competing zone policy")
		}
	}
	if !seenCore || !seenPID || !seenAccounting {
		return fmt.Errorf("original compact Guest kernelcore, hard PID or memory accounting is missing")
	}
	return nil
}

func (p CompactBoot) KernelArguments() ([]string, error) {
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return []string{fmt.Sprintf("kernelcore=%dK", p.KernelCoreKiB),
		fmt.Sprintf("neonvm.pid_max_limit=%d", p.PIDHardLimit), CompactMemoryAccountingArg}, nil
}
