//go:build linux

package main

import (
	"context"
	"encoding/json"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"github.com/stretchr/testify/require"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"os/exec"
	"testing"
)

func hostBackingLaunchFixture(t *testing.T) (*vmv1.VirtualMachineSpec, vmguard.HostBackingBirthBudget) {
	t.Helper()
	s := &vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{RuntimeContractVersion: vmv1.RuntimeContractHostHuge, HostMemoryBacking: &vmv1.DSGAHostMemoryBacking{ProtocolVersion: 1, PageSizeBytes: 2 << 20, RunnerNormalMemoryBytes: 512 << 20}}}
	s.Guest.MemorySlotSize = resource.MustParse("1Gi")
	s.Guest.MemorySlots.Min, s.Guest.MemorySlots.Max, s.Guest.MemorySlots.Use = 1, 4, 1
	s.PodResources = core.ResourceRequirements{Requests: core.ResourceList{core.ResourceMemory: resource.MustParse("512Mi"), "hugepages-2Mi": resource.MustParse("4Gi")}, Limits: core.ResourceList{core.ResourceMemory: resource.MustParse("512Mi"), "hugepages-2Mi": resource.MustParse("4Gi")}}
	raw, err := json.Marshal(s)
	require.NoError(t, err)
	return s, vmguard.HostBackingBirthBudget{ProtocolVersion: 1, FrozenVMSpecSHA256: vmguard.SourceDigest(raw), RunnerNormalMemoryBytes: 512 << 20, Geometry: hostbacking.Geometry{PageSizeBytes: 2 << 20, BaseBytes: 256 << 20, MaximumBytes: 4 << 30, VirtioBlockBytes: 8 << 20}}
}
func TestHostBackingLaunchRejectsAnyFrozenSpecDrift(t *testing.T) {
	for _, mode := range []string{"exact", "guest-target", "normal-cap", "huge-limit", "cpu-flag", "host-page", "runtime-version"} {
		t.Run(mode, func(t *testing.T) {
			s, b := hostBackingLaunchFixture(t)
			switch mode {
			case "guest-target":
				s.Guest.MemorySlots.Use = 2
			case "normal-cap":
				s.DSGABootstrap.HostMemoryBacking.RunnerNormalMemoryBytes++
			case "huge-limit":
				s.PodResources.Limits["hugepages-2Mi"] = resource.MustParse("2Gi")
			case "cpu-flag":
				s.ServiceAccountName = "changed-runner-account"
			case "host-page":
				s.DSGABootstrap.HostMemoryBacking.PageSizeBytes = 1 << 30
			case "runtime-version":
				s.DSGABootstrap.RuntimeContractVersion = 1
			}
			err := validateHostBackingLaunchSpec(s, b)
			if mode == "exact" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
func TestHostBackingLaunchKeepsLegacyAndRequiresOriginalRunner(t *testing.T) {
	for _, version := range []uint32{0, 1} {
		s := &vmv1.VirtualMachineSpec{DSGABootstrap: &vmv1.DSGABootstrap{RuntimeContractVersion: version}}
		command := exec.Command("/bin/true")
		before := append([]string(nil), command.Args...)
		closeFDs, err := prepareOriginalHostBacking(context.Background(), s, nil, nil, command)
		require.NoError(t, err)
		closeFDs()
		require.Equal(t, before, command.Args)
		require.Empty(t, command.ExtraFiles)
	}
	s, _ := hostBackingLaunchFixture(t)
	command := exec.Command("/bin/true")
	closeFDs, err := prepareOriginalHostBacking(context.Background(), s, nil, nil, command)
	require.Error(t, err)
	require.Nil(t, closeFDs)
	require.Empty(t, command.ExtraFiles)
	require.Nil(t, command.Process, "missing original birth must reject before Start")
}
