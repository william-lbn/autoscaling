package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"math"
	"os"
	"path/filepath"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

type compactRunnerPlan struct {
	boot       bootprotocol.CompactBoot
	runtimeSHA [32]byte
	kernelArgs []string
}

func compactRunnerFromAssets(assets map[string][]byte) (*compactRunnerPlan, error) {
	raw := assets[resourceguard.RuntimeResourceAssetName]
	var runtime resourceguard.RuntimeDocument
	if err := json.Unmarshal(raw, &runtime); err != nil {
		return nil, err
	}
	source, err := runtime.Source()
	if err != nil || source.CompactBoot == nil {
		return nil, err
	}
	if runtime.ProtocolVersion != 3 {
		return nil, fmt.Errorf("original compact Runner requires runtime v3")
	}
	expected, err := resourceguard.RenderRuntimePolicyAssets(raw)
	if err != nil {
		return nil, err
	}
	if len(expected)+1 != len(assets) {
		return nil, fmt.Errorf("original compact Runner asset inventory differs")
	}
	for name, want := range expected {
		if got, ok := assets[name]; !ok || !bytes.Equal(want, got) {
			return nil, fmt.Errorf("original compact Runner asset differs: %s", name)
		}
	}
	args, err := source.CompactBoot.KernelArguments()
	if err != nil {
		return nil, err
	}
	return &compactRunnerPlan{boot: *source.CompactBoot, runtimeSHA: sha256.Sum256(raw), kernelArgs: args}, nil
}

// The boot witness describes the initial cgroup, including the quota that
// must be read back before starting the Guest. The immutable VM range and
// Pod commitment describe capacity, not a request to change that quota.
// A compact kernel can only vary bandwidth within its original topology.
// Later adjustments still require a matching Owner intent and generation.
func (p *compactRunnerPlan) validateBirthCPU(spec *vmv1.VirtualMachineSpec) error {
	maximum, reserved, err := spec.DSGARuntimeCPUBudget()
	if err != nil || p == nil || p.boot.Validate() != nil {
		return fmt.Errorf("compact launch requires a verified CPU commitment")
	}
	cpus := spec.Guest.CPUs
	if cpus.Use != cpus.Min || uint32(cpus.Use) != p.boot.CPUMillicores || maximum > reserved {
		return fmt.Errorf("compact CPU at birth differs from the original selection")
	}
	if cpus.Min == cpus.Max {
		return nil
	}
	ceiling := p.boot
	ceiling.CPUMillicores = maximum
	if spec.DSGABootstrap.RuntimeContractVersion != vmv1.RuntimeContractFixedCPU ||
		reserved != maximum || cpus.Max.RoundedUp() != cpus.Min.RoundedUp() || ceiling.Validate() != nil {
		return fmt.Errorf("compact CPU range differs from the kernel or reserved bandwidth")
	}
	return nil
}

func (p *compactRunnerPlan) memoryArguments(cfg *Config, spec *vmv1.VirtualMachineSpec) ([]string, error) {
	initial := cfg.initialBootstrap
	if p == nil || initial == nil || spec.DSGABootstrap == nil || cfg.architecture != architectureAmd64 ||
		cfg.cpuScalingMode != vmv1.CpuScalingModeSysfs || cfg.appendKernelCmdline != "" || cfg.migrationProfile != nil ||
		spec.EnableAcceleration == nil || !*spec.EnableAcceleration ||
		initial.OriginalBaseBytes != uint64(p.boot.MemoryBytes) || sha256.Sum256(initial.RuntimeJSON) != p.runtimeSHA {
		return nil, fmt.Errorf("compact launch differs from original immutable Runner plan")
	}
	if err := p.validateBirthCPU(spec); err != nil {
		return nil, err
	}
	slot, exact := spec.Guest.MemorySlotSize.AsInt64()
	slots := spec.Guest.MemorySlots
	if !exact || slot <= 0 || slots.Min == 0 || slots.Use != slots.Min || slots.Max != slots.Min ||
		uint64(slots.Max) > math.MaxInt64/uint64(slot) {
		return nil, fmt.Errorf("compact launch needs original fixed memory geometry")
	}
	base := uint64(slot) * uint64(slots.Min)
	return bootprotocol.InitialMemoryArguments(bootprotocol.InitialMemoryFixed, initial.OriginalBaseBytes, base, base)
}

func (p *compactRunnerPlan) verifyKernel(file string) error {
	if !filepath.IsAbs(file) || filepath.Clean(file) != file {
		return fmt.Errorf("original compact kernel path is invalid")
	}
	start, err := os.Lstat(file)
	if err != nil || !start.Mode().IsRegular() || start.Mode().Perm()&0022 != 0 || start.Size() <= 0 || start.Size() > 128<<20 {
		return fmt.Errorf("original compact kernel is not a protected finite regular file")
	}
	handle, err := os.Open(file)
	if err != nil {
		return err
	}
	defer handle.Close()
	actual, err := handle.Stat()
	if err != nil || !os.SameFile(start, actual) {
		return fmt.Errorf("original compact kernel file changed during open")
	}
	sum := sha256.New()
	n, err := io.Copy(sum, io.LimitReader(handle, start.Size()+1))
	if err != nil || n != start.Size() || hex.EncodeToString(sum.Sum(nil)) != p.boot.KernelSHA256 {
		return fmt.Errorf("original compact kernel bytes differ from published build")
	}
	end, err := os.Lstat(file)
	if err != nil || !os.SameFile(start, end) || end.Size() != start.Size() || end.ModTime() != start.ModTime() {
		return fmt.Errorf("original compact kernel changed during read")
	}
	return nil
}
