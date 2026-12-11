package main

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"math"
)

// 明确首版base选择；BootUpper仅限制此选择，不是观测事实。真正base仍由原QMP核验。
// 不从当前RSS、spec.Use、环境变量或现有requested-size推导初始Origin。
const managedInitialBaseBytes uint64 = 256 << 20
const trustedControllerInitialBaseBytes uint64 = 512 << 20

func initialBootMemoryArguments(cfg *Config, spec *vmv1.VirtualMachineSpec) ([]string, error) {
	if cfg == nil || spec == nil {
		return nil, fmt.Errorf("original Runner inputs missing")
	}
	if cfg.compactBoot != nil {
		args, err := cfg.compactBoot.memoryArguments(cfg, spec)
		if err != nil {
			return nil, err
		}
		// Keep the original Guest at QEMU prelaunch until the Host has persisted its initial proof.
		return append(args, "-S"), nil
	}
	enabled := cfg.runtimeBoot != nil && cfg.runtimeBoot.Enabled()
	if !enabled {
		if cfg.initialBootstrap != nil {
			return nil, fmt.Errorf("initial mode without original boot requirements")
		}
		return nil, nil
	}
	initial := cfg.initialBootstrap
	if spec.DSGABootstrap == nil || cfg.architecture != architectureAmd64 || cfg.cpuScalingMode != vmv1.CpuScalingModeSysfs || initial == nil {
		return nil, fmt.Errorf("new boot requires original managed amd64 sysfs mode and fixed base")
	}
	hash := sha256.Sum256(initial.RuntimeJSON)
	if hex.EncodeToString(hash[:]) != cfg.runtimeBoot.RuntimeDocumentSHA256() || initial.OriginalBaseBytes > cfg.runtimeBoot.BootMemoryUpperBoundBytes() {
		return nil, fmt.Errorf("initial mode differs from original runtime bytes")
	}
	// 只有已绑定同一原raw的执行模型可选择另一个固定base；不能按请求、
	// 当前Use/占用或BootUpper推导值，也不能修改initial字段绕过最终核验。
	fixedBase, err := initialBaseForRuntime(initial.RuntimeJSON)
	if err != nil || initial.OriginalBaseBytes != fixedBase {
		return nil, fmt.Errorf("initial base differs from original runtime execution model")
	}
	slot, exact := spec.Guest.MemorySlotSize.AsInt64()
	slots := spec.Guest.MemorySlots
	if !exact || slot <= 0 || slots.Min < 1 || slots.Max < slots.Min || uint64(slots.Max) > math.MaxInt64/uint64(slot) {
		return nil, fmt.Errorf("initial memory geometry overflows")
	}
	minimum, maximum := uint64(slots.Min)*uint64(slot), uint64(slots.Max)*uint64(slot)
	return bootprotocol.InitialMemoryArguments(bootprotocol.InitialMemoryVirtio, initial.OriginalBaseBytes, minimum, maximum)
}
