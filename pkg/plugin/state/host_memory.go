package state

import (
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/api"
	"k8s.io/apimachinery/pkg/api/resource"
)

func (p Pod) hostMemory() PodResources[api.Bytes] {
	switch p.HostMemoryAccountingVersion {
	case 0:
		return p.Mem
	case 1:
		if p.HostNormalCommitted == 0 || p.HostGuestMaximum == 0 {
			panic("incomplete internal Host normal/Guest memory view")
		}
		return PodResources[api.Bytes]{Reserved: p.HostNormalCommitted, Requested: p.HostNormalCommitted, Factor: 0, Overcommit: resource.NewQuantity(1, resource.DecimalSI)}
	default:
		panic(fmt.Sprintf("unknown internal Host memory view version %d", p.HostMemoryAccountingVersion))
	}
}
