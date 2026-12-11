package resourceguard

import (
	"fmt"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

// CompactPhysicalBounds is derived from the original Guest's fixed x86
// zone layout, hard task namespace, and allocator controls.
type CompactPhysicalBounds struct {
	NonmovablePresentPages uint64 `json:"nonmovable_present_pages"`
	MovablePresentPages    uint64 `json:"movable_present_pages"`
	PIDHardLimit           uint32 `json:"pid_hard_limit"`
	PageListHighFraction   uint32 `json:"page_list_high_fraction"`
	MinFreeKiB             uint64 `json:"min_free_kib"`
	WatermarkScale         uint32 `json:"watermark_scale"`
	ConcurrentTaskLimit    uint32 `json:"concurrent_task_limit,omitempty"`
}

func (b CompactPhysicalBounds) taskContexts(profile string, postgres uint64) (uint64, error) {
	if profile == CompactFixedV2PhysicalKernelProfileID {
		if b.ConcurrentTaskLimit != bootprotocol.CompactV2TaskLimit || b.PIDHardLimit != bootprotocol.CompactV2PIDNumberLimit || postgres > uint64(b.ConcurrentTaskLimit) {
			return 0, fmt.Errorf("compact v2 original task or PID budget differs")
		}
		// 单 vCPU 的 idle 不占用非零身份。新旧资格的最坏上下文均为 301。
		return uint64(b.ConcurrentTaskLimit) + 1, nil
	}
	if b.ConcurrentTaskLimit != 0 || b.PIDHardLimit < 301 || uint64(b.PIDHardLimit) > normalInflightHardTasks || postgres > uint64(b.PIDHardLimit) {
		return 0, fmt.Errorf("compact v1 original PID budget differs")
	}
	return uint64(b.PIDHardLimit), nil
}

func compactGuardBudget(limits Limits, guest CompactGuestStartup) (uint64, GuestQualificationOutside, error) {
	var out GuestQualificationOutside
	b := guest.Physical
	page := guest.PageBytes
	j, err := b.taskContexts(guest.Kernel.ProfileID, uint64(limits.PidsMaxTasks))
	if err != nil {
		return 0, out, err
	}
	if page != normalInflightBasePage || guest.PossibleCPUs != 1 ||
		b.NonmovablePresentPages < guest.ManagedNonmovable || b.NonmovablePresentPages > uint64(limits.MemoryMaxBytes)/page ||
		b.MovablePresentPages < guest.ManagedMovable ||
		b.PageListHighFraction < 8 || b.MinFreeKiB == 0 || b.WatermarkScale == 0 || b.WatermarkScale > 3000 ||
		guest.ManagedNonmovable == 0 || guest.ManagedMovable == 0 {
		return 0, out, fmt.Errorf("compact original kernel capacity, PID or allocator controls differ")
	}
	kernel, err := normalInflightMultiply(b.NonmovablePresentPages, page)
	if err != nil {
		return 0, out, err
	}
	counterGap := 4 * 128 * page
	normal, err := normalInflightSum(guest.PrivateMemoryBytes, guest.ArraysMemoryBytes, kernel, counterGap)
	if err != nil || normal > uint64(limits.MemoryMaxBytes) {
		return 0, out, fmt.Errorf("compact Normal budget does not cover original leaves, force charge and counter gap")
	}

	stacks := normalInflightIRQStackBytes + normalInflightExceptionStackBytes
	irqContexts := (stacks+normalInflightPTRegsBytes-1)/normalInflightPTRegsBytes + 3
	contextPages := irqContexts*(normalInflightPagevec+4) + j*(normalInflightPagevec+4) + kernel/normalInflightKernelStack
	occupied, err := normalInflightMultiply(contextPages, page)
	if err != nil {
		return 0, out, err
	}
	pcp, watermark, err := compactAllocatorReserve(guest)
	if err != nil {
		return 0, out, err
	}
	kernelRoot, err := normalInflightMultiply(kernel, 2)
	if err != nil {
		return 0, out, err
	}
	stock := 64 * page
	system := uint64(limits.SystemMemoryMaxBytes)
	// The exact compiled Compact build excludes migration and compaction.
	// All other original Normal/Outside contributors remain charged.
	total, err := normalInflightSum(system, kernelRoot, occupied, stock, pcp, watermark)
	if err != nil || total > uint64(limits.OutsideUpperBytes) {
		return 0, out, fmt.Errorf("compact Outside budget does not cover complete fixed-kernel terms")
	}
	out = GuestQualificationOutside{
		SystemBytes: control.Uint64(system), KernelAndInitialRootBytes: control.Uint64(kernelRoot),
		ConditionalOccupiedBytes: control.Uint64(occupied), CPUStockPaidBytes: control.Uint64(stock),
		PCPFreeReserveBytes: control.Uint64(pcp), WatermarkFreeReserveBytes: control.Uint64(watermark),
		TotalBytes: control.Uint64(total),
	}
	return normal, out, nil
}

func compactAllocatorReserve(guest CompactGuestStartup) (uint64, uint64, error) {
	b := guest.Physical
	p, present := guest.PageBytes, b.MovablePresentPages
	high, err := normalInflightCeilDiv(present, uint64(b.PageListHighFraction))
	if err != nil {
		return 0, 0, err
	}
	high, err = normalInflightSum(high, 4*63, 3*63, 8)
	if err != nil {
		return 0, 0, err
	}
	pcp, err := normalInflightMultiply(high, p)
	if err != nil {
		return 0, 0, err
	}
	minBytes, err := normalInflightMultiply(b.MinFreeKiB, 1024)
	if err != nil {
		return 0, 0, err
	}
	weighted, err := normalInflightMultiply(minBytes/p, present)
	if err != nil {
		return 0, 0, err
	}
	distance, err := normalInflightCeilDiv(weighted, guest.ManagedNonmovable)
	if err != nil {
		return 0, 0, err
	}
	distance, err = normalInflightCeilDiv(distance, 4)
	if err != nil {
		return 0, 0, err
	}
	scaled, err := normalInflightMultiply(present, uint64(b.WatermarkScale))
	if err != nil {
		return 0, 0, err
	}
	scaled, err = normalInflightCeilDiv(scaled, 10000)
	if err != nil {
		return 0, 0, err
	}
	promo, err := normalInflightMultiply(max(distance, scaled), 3)
	if err != nil {
		return 0, 0, err
	}
	promo, err = normalInflightSum(promo, 128)
	if err != nil {
		return 0, 0, err
	}
	watermark, err := normalInflightMultiply(promo, p)
	return pcp, watermark, err
}
