package plugin

import (
	"github.com/neondatabase/autoscaling/pkg/api"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostscheduler"
	"github.com/neondatabase/autoscaling/pkg/plugin/state"
	"math"
)

func applyHostMemoryAllocation(p *state.Pod, row hostguard.Placement) {
	if row.HostMemory == nil {
		return
	}
	normal, err := row.Bytes()
	if err != nil {
		panic("validated original Host normal allocation required")
	}
	p.HostMemoryAccountingVersion = hostguard.HostMemoryAccountingVersion
	p.HostNormalCommitted = api.Bytes(normal)
	p.HostGuestMaximum = api.Bytes(row.MemoryBytes)
	if row.HostMemory.Kind == hostguard.HostMemoryHugeFixed {
		p.HostGuestMaximum = api.Bytes(row.HostMemory.MaximumVMBytes)
	}
}

// 只调整本次proposal的Host normal视图，Guest目标仍在Pod.Mem；完整Huge池
// 已由同次HostService原Node全账只读试算，最终授予仍须原Node一个CAS。
func applyHostMemoryPreview(node *state.Node, candidate state.Pod, preview *hostscheduler.PlacementPreview) bool {
	if preview == nil || preview.HostMemoryAccountingVersion == 0 {
		return true
	}
	if preview.HostMemoryAccountingVersion != hostguard.HostMemoryAccountingVersion || preview.AllocatableNormalBytes == 0 {
		return false
	}
	held := make(map[string]hostguard.Placement, len(preview.Held))
	for _, row := range preview.Held {
		if row.HostMemory == nil || row.HostMemory.Validate() != nil {
			return false
		}
		if _, err := row.Bytes(); err != nil {
			return false
		}
		held[row.PodUID] = row
	}
	for uid, pod := range node.Pods() {
		row, ok := held[string(uid)]
		if !ok {
			return false
		}
		copy := pod
		applyHostMemoryAllocation(&copy, row)
		node.UpdatePod(pod, copy)
		delete(held, string(uid))
	}
	outside := preview.SystemNormalBytes
	for uid, row := range held {
		if uid == string(candidate.UID) {
			continue
		}
		normal, err := row.Bytes()
		if err != nil || normal > control.Uint64(math.MaxUint64)-outside {
			return false
		}
		outside += normal
	}
	if outside > preview.AllocatableNormalBytes {
		return false
	}
	available := api.Bytes(preview.AllocatableNormalBytes - outside)
	node.Mem.Total = min(node.Mem.Total, available)
	node.Mem.Watermark = min(node.Mem.Watermark, node.Mem.Total)
	return true
}
