package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

func compactRunnerAssets(t *testing.T) map[string][]byte {
	t.Helper()
	old := trustedInitialBaseAssets(t, resourceguard.TrustedControllerExecutionModel, 512<<20)
	var runtime resourceguard.RuntimeDocument
	if err := json.Unmarshal(old[resourceguard.RuntimeResourceAssetName], &runtime); err != nil {
		t.Fatal(err)
	}
	source, err := runtime.Source()
	if err != nil {
		t.Fatal(err)
	}
	build, err := resourceguard.LookupPhysicalKernelBuild(resourceguard.CompactFixedV1PhysicalKernelProfileID)
	if err != nil {
		t.Fatal(err)
	}
	source.Limits = resourceguard.Limits{
		MemoryMaxBytes: 352 << 20, OutsideUpperBytes: 625 << 20, SystemMemoryMaxBytes: 16 << 20,
		AddressSpaceMaxBytes: 768 << 20, PidsMaxTasks: 256,
		HugePools: []resourceguard.HugePool{{PageSizeKB: 2048}, {PageSizeKB: 1048576}},
	}
	source.CompactBoot = &bootprotocol.CompactBoot{ProtocolVersion: 1, MemoryBytes: 1 << 30, CPUMillicores: 500,
		KernelCoreKiB: 192 << 10, KernelSHA256: build.KernelArtifactSHA256, PIDHardLimit: 301}
	var templates struct {
		ProtocolVersion int    `json:"protocol_version"`
		Scope           string `json:"scope"`
		Templates       []struct {
			Asset  string         `json:"asset"`
			Policy map[string]any `json:"policy"`
		} `json:"templates"`
	}
	if err := json.Unmarshal(runtime.PolicyTemplatesJSON, &templates); err != nil {
		t.Fatal(err)
	}
	for _, item := range templates.Templates {
		p := item.Policy
		switch item.Asset {
		case "dsga-physical-kernel.json":
			p["profile_id"], p["kernel_release"], p["kernel_notes_sha256"] = build.ProfileID, build.KernelRelease, build.KernelNotesSHA256
			p["kernel_artifact_sha256"], p["kernel_config_sha256"] = build.KernelArtifactSHA256, build.KernelConfigSHA256
		case "dsga-kernel-bootstrap.json":
			p["protocol_version"], p["profile_id"], p["max_user_namespaces"] = 2, build.ProfileID, "0"
			p["controls"].(map[string]any)["pid_max"] = source.CompactBoot.PIDHardLimit
		case "dsga-prebootstrap-system.json":
			p["protocol_version"], p["physical_profile_id"], p["boot_memory_upper_bytes"] = 3, build.ProfileID, source.Limits.SystemMemoryMaxBytes
		case "dsga-normal-split.json":
			p["protocol_version"], p["memory_origin_protocol_version"], p["physical_profile_id"] = 4, 2, build.ProfileID
		}
	}
	runtime.PolicyTemplatesJSON, err = json.Marshal(templates)
	if err != nil {
		t.Fatal(err)
	}
	templateSum := sha256.Sum256(runtime.PolicyTemplatesJSON)
	runtime.PolicyTemplatesSHA256 = hex.EncodeToString(templateSum[:])
	runtime.ProtocolVersion = 3
	runtime.ComputeStartup = &resourceguard.RuntimeComputeStartup{ProtocolVersion: 1, WorkloadName: "compact-workload",
		NativeConfigSHA256: strings.Repeat("ab", 32), ControlKeyID: "compact-key"}
	runtime.SourceJSON, err = json.Marshal(source)
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(runtime.SourceJSON)
	runtime.SourceSHA256 = hex.EncodeToString(sum[:])
	raw, err := json.Marshal(runtime)
	if err != nil {
		t.Fatal(err)
	}
	assets, err := resourceguard.RenderRuntimePolicyAssets(raw)
	if err != nil {
		t.Fatal(err)
	}
	assets[resourceguard.RuntimeResourceAssetName] = raw
	return assets
}

func TestCompactRunnerUsesFrozenStaticArguments(t *testing.T) {
	assets := compactRunnerAssets(t)
	initial := &Config{architecture: architectureAmd64, cpuScalingMode: vmv1.CpuScalingModeSysfs}
	if err := configureRuntimeBootRequirements(initial, assets); err != nil {
		t.Fatal(err)
	}
	if selected, err := fixedRuntimeISOSelected(assets); err != nil || !selected {
		t.Fatalf("compact fixed ISO selection: %v %v", selected, err)
	}
	acceleration := true
	spec := &vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{RuntimeContractVersion: vmv1.RuntimeContractFixedCPU},
		EnableAcceleration: &acceleration,
		PodResources: core.ResourceRequirements{
			Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("500m")},
			Limits:   core.ResourceList{core.ResourceCPU: resource.MustParse("500m")},
		}}
	spec.Guest.MemorySlotSize = resource.MustParse("8Mi")
	spec.Guest.MemorySlots.Min, spec.Guest.MemorySlots.Use, spec.Guest.MemorySlots.Max = 128, 128, 128
	spec.Guest.CPUs.Min, spec.Guest.CPUs.Use, spec.Guest.CPUs.Max = 500, 500, 500
	got, err := initialBootMemoryArguments(initial, spec)
	if err != nil || !reflect.DeepEqual(got, []string{"-m", "size=1024M", "-S"}) || validateFixedRuntimeVMSpec(initial, spec) != nil {
		t.Fatalf("frozen static Runner arguments: %v %v", got, err)
	}
	line := makeKernelCmdline(initial, nil, spec, &vmv1.VirtualMachineStatus{}, "")
	if initial.compactBoot.boot.ValidateKernelCommandLine(line) != nil ||
		!strings.Contains(line, "neonvm.pid_max_limit=301") || strings.Contains(line, "memhp_default_state") {
		t.Fatalf("compact kernel args differ: %s", line)
	}
	spec.Guest.CPUs.Use = 600
	if _, err := initialBootMemoryArguments(initial, spec); err == nil {
		t.Fatal("compact plan accepted changed CPU intent")
	}
	assets["unexpected"] = []byte("foreign asset")
	if err := configureRuntimeBootRequirements(initial, assets); err == nil || initial.compactBoot != nil {
		t.Fatal("compact plan accepted unexpected runtime asset or retained old configuration")
	}
}

func TestCompactRunnerKernelBytesMustMatch(t *testing.T) {
	file := filepath.Join(t.TempDir(), "bzImage")
	raw := []byte("fixture compact kernel")
	if err := os.WriteFile(file, raw, 0600); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	p := &compactRunnerPlan{boot: bootprotocol.CompactBoot{KernelSHA256: hex.EncodeToString(sum[:])}}
	if err := p.verifyKernel(file); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(file, []byte("a replacement kernel"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := p.verifyKernel(file); err == nil {
		t.Fatal("compact Runner accepted a replacement kernel")
	}
}

func compactBandwidthSelection(t *testing.T, ceiling vmv1.MilliCPU) (*Config, *vmv1.VirtualMachineSpec) {
	t.Helper()
	assets := compactRunnerAssets(t)
	initial := &Config{architecture: architectureAmd64, cpuScalingMode: vmv1.CpuScalingModeSysfs}
	if err := configureRuntimeBootRequirements(initial, assets); err != nil {
		t.Fatal(err)
	}
	if selected, err := fixedRuntimeISOSelected(assets); err != nil || !selected {
		t.Fatalf("compact fixed ISO selection: %v %v", selected, err)
	}
	acceleration := true
	spec := &vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{RuntimeContractVersion: vmv1.RuntimeContractFixedCPU},
		EnableAcceleration: &acceleration,
		PodResources: core.ResourceRequirements{
			Requests: core.ResourceList{core.ResourceCPU: resource.MustParse("500m")},
			Limits:   core.ResourceList{core.ResourceCPU: resource.MustParse("500m")},
		}}
	spec.Guest.MemorySlotSize = resource.MustParse("8Mi")
	spec.Guest.MemorySlots.Min, spec.Guest.MemorySlots.Use, spec.Guest.MemorySlots.Max = 128, 128, 128
	spec.Guest.CPUs.Min, spec.Guest.CPUs.Use, spec.Guest.CPUs.Max = 500, 500, 500
	spec.Guest.CPUs.Max = ceiling
	spec.PodResources.Requests[core.ResourceCPU] = *ceiling.ToResourceQuantity()
	spec.PodResources.Limits[core.ResourceCPU] = *ceiling.ToResourceQuantity()
	return initial, spec
}

func TestCompactBandwidthKeepsOriginalBirth(t *testing.T) {
	for _, upper := range []vmv1.MilliCPU{750, 1000} {
		cfg, spec := compactBandwidthSelection(t, upper)
		original := cfg.compactBoot.boot
		got, err := initialBootMemoryArguments(cfg, spec)
		if err != nil || !reflect.DeepEqual(got, []string{"-m", "size=1024M", "-S"}) ||
			cfg.compactBoot.boot != original || spec.Guest.CPUs.Use != 500 || spec.Guest.CPUs.Max != upper {
			t.Fatalf("birth was not preserved for ceiling %d: %v %v", upper, got, err)
		}
	}
}

func TestCompactBandwidthRejectsUnboundBirth(t *testing.T) {
	for i, mutate := range []func(*vmv1.VirtualMachineSpec){
		func(v *vmv1.VirtualMachineSpec) { v.Guest.CPUs.Min = 250 },
		func(v *vmv1.VirtualMachineSpec) { v.Guest.CPUs.Use = 750 },
		func(v *vmv1.VirtualMachineSpec) { v.Guest.CPUs.Use = 1000 },
		func(v *vmv1.VirtualMachineSpec) { v.DSGABootstrap.RuntimeContractVersion = 0 },
		func(v *vmv1.VirtualMachineSpec) { v.DSGABootstrap = nil },
		func(v *vmv1.VirtualMachineSpec) { v.Guest.MemorySlots.Max++ },
	} {
		cfg, spec := compactBandwidthSelection(t, 1000)
		mutate(spec)
		if _, err := initialBootMemoryArguments(cfg, spec); err == nil {
			t.Fatalf("accepted stale boot choice %d", i)
		}
	}
}

func TestCompactBandwidthRejectsForeignReservation(t *testing.T) {
	for _, limits := range [][2]string{{"500m", "500m"}, {"500m", "1"}, {"1", "1500m"}, {"2", "2"}} {
		cfg, spec := compactBandwidthSelection(t, 1000)
		spec.PodResources.Requests[core.ResourceCPU] = resource.MustParse(limits[0])
		spec.PodResources.Limits[core.ResourceCPU] = resource.MustParse(limits[1])
		if _, err := initialBootMemoryArguments(cfg, spec); err == nil {
			t.Fatalf("accepted unrelated reservation %v", limits)
		}
	}
}

func TestCompactBandwidthCannotGrowTopology(t *testing.T) {
	cfg, spec := compactBandwidthSelection(t, 1250)
	if _, err := initialBootMemoryArguments(cfg, spec); err == nil {
		t.Fatal("accepted a second vCPU for a fixed topology")
	}
}
