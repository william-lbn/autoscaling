//go:build linux

package hostbacking

import (
	"fmt"
)

// 本方法仅按原FD的真实smaps虚拟地址匹配两RAMBlock，不从QOM ID推region。
// 不重开任意路径/扫描宿主；withOriginal必须是原Start/唯一Wait下的pidfd窗口。
func (b *Backing) MatchRAMBlocks(withOriginal func(func(int, uint64) error) error, blocks []RAMBlock) (RAMBlockBindings, error) {
	var none RAMBlockBindings
	if b == nil || withOriginal == nil || len(blocks) == 0 || len(blocks) > 128 {
		return none, fmt.Errorf("original bounded RAMBlock capture required")
	}
	b.mu.Lock()
	defer b.mu.Unlock()
	if b.base == nil || b.virtio == nil {
		return none, fmt.Errorf("original Host backing closed")
	}
	var out RAMBlockBindings
	err := withOriginal(func(pid int, start uint64) error {
		if pid <= 0 || start == 0 {
			return fmt.Errorf("original QEMU process required")
		}
		raw, err := readBounded(fmt.Sprintf("/proc/%d/smaps", pid), 8<<20)
		if err != nil {
			return err
		}
		for index, original := range []FileIdentity{b.baseIdentity, b.virtioIdentity} {
			candidates, matched := 0, 0
			var chosen RAMBlock
			for _, block := range blocks {
				if block.ReadOnly || block.HostAddress == 0 || block.HostAddress > ^uint64(0)-block.MaximumBytes || block.HostAddress%b.geometry.PageSizeBytes != 0 || block.PageSizeBytes != b.geometry.PageSizeBytes || block.MaximumBytes != original.SizeBytes || block.UsedBytes != original.SizeBytes {
					continue
				}
				candidates++
				if candidates > 8 {
					return fmt.Errorf("ambiguous actual huge RAMBlock candidates")
				}
				if _, err = inspectMappingsForAddress(raw, original, block.HostAddress); err == nil {
					matched++
					chosen = block
				}
			}
			if matched != 1 {
				return fmt.Errorf("RAMBlock does not uniquely cover original hugetlb inode/VMA")
			}
			if index == 0 {
				out.Base = chosen
			} else {
				out.Virtio = chosen
			}
		}
		if out.Base.RegionID == out.Virtio.RegionID || out.Base.HostAddress < out.Virtio.HostAddress+out.Virtio.MaximumBytes && out.Virtio.HostAddress < out.Base.HostAddress+out.Base.MaximumBytes {
			return fmt.Errorf("actual original RAMBlocks alias")
		}
		return nil
	})
	if err != nil {
		return none, err
	}
	return out, nil
}
