//go:build linux

package vmguard

import (
	"encoding/json"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func hostCaptureBoundsFixture() (*hostBackingLaunch, hostBackingLiveCapture) {
	g := hostbacking.Geometry{PageSizeBytes: 2 << 20, BaseBytes: 8 << 20, MaximumBytes: 16 << 20, VirtioBlockBytes: 8 << 20}
	h := &hostBackingLaunch{launch: &hostBackingLaunchRecord{}, budget: HostBackingBirthBudget{Geometry: g, RunnerNormalMemoryBytes: 256 << 20}, groupDevice: 12, groupInode: 34}
	v := hostBackingLiveCapture{Backing: hostbacking.Observation{Geometry: g, QEMUPID: 123, QEMUStartTicks: 456}, Kernel: hostbacking.KernelFacts{ProtocolVersion: 1, Scope: hostbacking.KernelFactsScope, ObservedBootTimeNS: 1, QEMUPID: 123, QEMUStartTicks: 456, CgroupDevice: 12, CgroupInode: 34, KernelRelease: "explicit-component-model", MountInfoSHA256: strings.Repeat("ab", 32), MemoryMaximum: hostbacking.KernelLimit{Bytes: 256 << 20}, MemoryHigh: hostbacking.KernelLimit{Unlimited: true}, MemoryStatistics: map[string]uint64{"anon": 123}, Pools: []hostbacking.KernelHugePool{{PageSizeBytes: g.PageSizeBytes, TotalPages: 16, FreePages: 12, ReservedPages: 4, Maximum: hostbacking.KernelLimit{Bytes: g.MaximumBytes}, CurrentBytes: 8 << 20, ReservationMaximum: hostbacking.KernelLimit{Bytes: g.MaximumBytes}, ReservationCurrentBytes: g.MaximumBytes}}}}
	return h, v
}

// 正向明确模型，不声称真实kernel IO。真实QEMU IO由独占Guest组件单独记录。
func TestHostBackingOriginCountersRemainIndependentAndBounded(t *testing.T) {
	for _, mode := range []string{"overlapping-current-reserved", "wrong-qemu", "wrong-cgroup", "memory-double-charge", "normal-limit-lost", "normal-limit-changed", "normal-over", "swap-unlimited", "swap-used", "pool-missing", "huge-limit-lost", "rsvd-limit-lost", "huge-over", "rsvd-over", "base-not-held", "surplus", "overcommit", "reserved-above-free", "unknown-hstate", "bounded-other-hstate"} {
		t.Run(mode, func(t *testing.T) {
			h, v := hostCaptureBoundsFixture()
			switch mode {
			case "overlapping-current-reserved":
				v.Kernel.Pools[0].CurrentBytes = 16 << 20
				v.Kernel.Pools[0].ReservationCurrentBytes = 16 << 20
			case "wrong-qemu":
				v.Kernel.QEMUPID++
			case "wrong-cgroup":
				v.Kernel.CgroupInode++
			case "memory-double-charge":
				v.Kernel.MemoryHugetlbAccountingOption = true
			case "normal-limit-lost":
				v.Kernel.MemoryMaximum = hostbacking.KernelLimit{Unlimited: true}
			case "normal-limit-changed":
				v.Kernel.MemoryMaximum.Bytes++
			case "normal-over":
				v.Kernel.MemoryCurrentBytes = v.Kernel.MemoryMaximum.Bytes + 1
			case "swap-unlimited":
				v.Kernel.SwapMaximum.Unlimited = true
			case "swap-used":
				v.Kernel.SwapCurrentBytes = 1
			case "pool-missing":
				v.Kernel.Pools = nil
			case "huge-limit-lost":
				v.Kernel.Pools[0].Maximum = hostbacking.KernelLimit{Unlimited: true}
			case "rsvd-limit-lost":
				v.Kernel.Pools[0].ReservationMaximum = hostbacking.KernelLimit{Unlimited: true}
			case "huge-over":
				v.Kernel.Pools[0].CurrentBytes++
				v.Kernel.Pools[0].CurrentBytes += 16 << 20
			case "rsvd-over":
				v.Kernel.Pools[0].ReservationCurrentBytes++
			case "base-not-held":
				v.Kernel.Pools[0].CurrentBytes = 0
			case "surplus":
				v.Kernel.Pools[0].SurplusPages = 1
			case "overcommit":
				v.Kernel.Pools[0].OvercommitPages = 1
			case "reserved-above-free":
				v.Kernel.Pools[0].ReservedPages = 13
			case "unknown-hstate":
				v.Kernel.Pools = append(v.Kernel.Pools, hostbacking.KernelHugePool{PageSizeBytes: 1 << 30, Maximum: hostbacking.KernelLimit{Unlimited: true}})
			case "bounded-other-hstate":
				v.Kernel.Pools = append(v.Kernel.Pools, hostbacking.KernelHugePool{PageSizeBytes: 1 << 30})
			}
			err := hostBackingCaptureBounds(h, v)
			if mode == "overlapping-current-reserved" || mode == "bounded-other-hstate" {
				require.NoError(t, err)
			} else {
				require.Error(t, err)
			}
		})
	}
}
func TestHostBackingOriginBackendAndRegionAreIndependent(t *testing.T) {
	_, v := hostCaptureBoundsFixture()
	v.Backing.BaseFile = hostbacking.FileIdentity{Device: 10, Inode: 11, SizeBytes: 8 << 20, PageSizeBytes: 2 << 20, Seals: 7}
	v.Backing.VirtioFile = hostbacking.FileIdentity{Device: 10, Inode: 12, SizeBytes: 8 << 20, PageSizeBytes: 2 << 20, Seals: 7}
	v.RAMBlocks = hostbacking.RAMBlockBindings{Base: hostbacking.RAMBlock{RegionID: "actual-base-region", MaximumBytes: 8 << 20}, Virtio: hostbacking.RAMBlock{RegionID: "0000:00:01.0/vmem0", MaximumBytes: 8 << 20}}
	refs := hostBackingRefObjects(v)
	require.Equal(t, "dsga-host-base", refs[0].BackendID)
	require.Equal(t, "actual-base-region", refs[0].RegionID)
	require.Equal(t, "vmem0", refs[1].BackendID)
	require.Equal(t, "0000:00:01.0/vmem0", refs[1].RegionID)
	require.Equal(t, uint64(0), refs[1].OffsetBytes)
}
func TestHostBackingOriginMissingOpaqueSourceCannotBeReady(t *testing.T) {
	var o *hostBackingHostOriginSource
	require.Error(t, o.recheckLocalLocked(nil))
	require.Error(t, o.recheckCommitLocked(nil))
	// 纯JSON事实/摘要不恢复任何私有producer、pidfd或耐久见证。
	raw := []byte(`{"protocol_version":1,"scope":"original-host-backing-live-capture-v1"}`)
	var record hostBackingHostCapture
	require.NoError(t, json.Unmarshal(raw, &record))
	fake := &hostBackingHostOriginSource{record: record}
	require.Error(t, fake.recheckLocalLocked(nil))
	require.Error(t, fake.recheckCommitLocked(nil))
}
