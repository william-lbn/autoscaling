package main

import (
	"bytes"
	"encoding/json"
	"fmt"
	"os"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

type normalImageReadback struct {
	Kind                string                                      `json:"kind"`
	ProtocolVersion     uint32                                      `json:"protocol_version"`
	Architecture        string                                      `json:"architecture"`
	BuildPlanSHA256     string                                      `json:"build_plan_sha256"`
	BaseImageSHA256     string                                      `json:"base_image_sha256"`
	SystemProfile       string                                      `json:"system_profile"`
	SystemSHA256        string                                      `json:"system_manifest_sha256"`
	NativeBirthSHA256   string                                      `json:"native_birth_manifest_sha256"`
	PostgreSQLMajor     uint32                                      `json:"postgres_major"`
	PostgreSQLELFSHA256 string                                      `json:"postgres_elf_sha256"`
	RuntimeELFSHA256    map[string]string                           `json:"runtime_elf_sha256"`
	PhysicalKernel      *resourceguard.PhysicalKernelBuildReference `json:"physical_kernel,omitempty"`
}

// Readback uses the same closure builders as image generation against an
// independently supplied plan, base image digest and PostgreSQL ELF digest.
func readbackNormalImage(root string, planRaw []byte, baseSHA string, major uint32, postgresSHA string) (normalImageReadback, error) {
	return readbackNormalImageForArrayHelper(root, planRaw, baseSHA, major, postgresSHA, 0, "")
}
func readbackNormalImageForArrayHelper(root string, planRaw []byte, baseSHA string, major uint32, postgresSHA string, helperContract uint32, helperSHA string) (normalImageReadback, error) {
	return readbackNormalImageForKernel(root, planRaw, baseSHA, major, postgresSHA, helperContract, helperSHA, "")
}

func readbackNormalImageForKernel(root string, planRaw []byte, baseSHA string, major uint32, postgresSHA string, helperContract uint32, helperSHA, kernelProfile string) (normalImageReadback, error) {
	var receipt normalImageReadback
	if !normalNativePGDigest(baseSHA) || !normalNativePGDigest(postgresSHA) {
		return receipt, fmt.Errorf("normal readback requires canonical base and PostgreSQL ELF digests")
	}
	plan, err := decodeNormalBuildPlan(planRaw)
	if err != nil {
		return receipt, err
	}
	image, err := newNormalNativeImage(root)
	if err != nil {
		return receipt, err
	}
	if err := image.checkNormalPGDataParent(plan, false); err != nil {
		return receipt, err
	}
	manifests := []struct {
		path     string
		limit    int64
		data     []byte
		identity os.FileInfo
	}{
		{path: normalPlanPath, limit: 64 << 10},
		{path: resourceguard.NormalSystemSourceManifestPath, limit: 1 << 20},
		{path: normalNativeBuildPath, limit: 32 << 10},
	}
	for i := range manifests {
		m := &manifests[i]
		m.data, m.identity, err = image.readManifest(m.path, m.limit)
		if err != nil {
			return receipt, err
		}
	}
	if !bytes.Equal(manifests[0].data, planRaw) {
		return receipt, fmt.Errorf("normal Guest plan differs from original build input")
	}

	systemInput, err := generateNormalSystemManifestForKernel(root, plan, baseSHA, 3, kernelProfile)
	if err != nil {
		return receipt, err
	}
	system, err := resourceguard.BuildNormalSystemClosureManifestJSON(systemInput, image.canonical, image.open, image.lstat)
	if err != nil {
		return receipt, err
	}
	system = append(system, '\n')
	if !bytes.Equal(system, manifests[1].data) {
		return receipt, fmt.Errorf("normal Guest System3 closure differs from original disk manifest")
	}

	native, err := resourceguard.BuildNativeBirthManifestJSONForArrayHelper(manifests[2].data, system, helperContract, helperSHA, image.canonical, image.open, image.lstat)
	if err != nil {
		return receipt, err
	}
	if err := validateNormalNativePGManifest(native, major, postgresSHA); err != nil {
		return receipt, err
	}
	if !bytes.Equal(native, manifests[2].data) {
		return receipt, fmt.Errorf("normal Guest NativeBirth closure differs from original disk manifest")
	}
	for _, m := range manifests {
		raw, identity, err := image.readManifest(m.path, m.limit)
		if err != nil {
			return receipt, err
		}
		if !resourceguard.NativeBirthBuildFileUnchanged(m.identity, identity) || !bytes.Equal(m.data, raw) {
			return receipt, fmt.Errorf("normal Guest manifest changed before readback: %s", m.path)
		}
	}

	// 从已经重新计算并与原盘逐字节比对的 System3 中取出 ELF 摘要。
	// 发行方可将它们和同一次构建产物比较，避免来源标签掩盖旧可执行文件。
	var inventory resourceguard.NormalSystemSourceManifest
	if err := json.Unmarshal(system, &inventory); err != nil {
		return receipt, err
	}
	runtimePaths := map[string]string{
		"/usr/local/bin/compute_ctl":      "compute_ctl",
		"/neonvm/bin/neonvmd":             "neonvmd",
		"/neonvm/bin/dsga-resource-guard": "dsga_resource_guard",
	}
	runtimeELFs := make(map[string]string, len(runtimePaths))
	for _, file := range inventory.Files {
		if component, ok := runtimePaths[file.Path]; ok {
			runtimeELFs[component] = file.SHA256
		}
	}
	if len(runtimeELFs) != len(runtimePaths) {
		return receipt, fmt.Errorf("normal Guest System3 lacks a runtime executable")
	}
	var physicalKernel *resourceguard.PhysicalKernelBuildReference
	if kernelProfile != "" {
		if inventory.Kernel.ProfileID != kernelProfile {
			return receipt, fmt.Errorf("normal Guest mounted System3 differs from the explicit physical kernel")
		}
		physicalKernel = &inventory.Kernel
	}

	return normalImageReadback{
		Kind: "normal-guest-root-readback", ProtocolVersion: 1, Architecture: targetArchLinuxAmd64,
		BuildPlanSHA256: normalDigest(planRaw), BaseImageSHA256: baseSHA,
		SystemProfile: resourceguard.NormalSystemSourceV3ProfileID, SystemSHA256: normalDigest(system),
		NativeBirthSHA256: normalDigest(native), PostgreSQLMajor: major, PostgreSQLELFSHA256: postgresSHA,
		RuntimeELFSHA256: runtimeELFs, PhysicalKernel: physicalKernel,
	}, nil
}
