package bootprotocol

import (
	"fmt"
	"math"
)

// InitialMemoryMode is chosen by the original boot caller. Equal business
// bounds alone do not select the fixed-memory boot path.
type InitialMemoryMode uint8

const (
	InitialMemoryVirtio InitialMemoryMode = iota + 1
	InitialMemoryFixed
)

const (
	initialMemoryMiB   = 1 << 20
	initialMemoryBlock = 8 * initialMemoryMiB
)

// InitialMemoryArguments renders exact QEMU memory arguments from frozen
// geometry. The resulting arguments are an intent until the original process
// is read back through QMP.
func InitialMemoryArguments(mode InitialMemoryMode, base, minimum, maximum uint64) ([]string, error) {
	if base == 0 || base > minimum || minimum > maximum || maximum > math.MaxInt64 ||
		base%initialMemoryBlock != 0 || minimum%initialMemoryBlock != 0 || maximum%initialMemoryBlock != 0 {
		return nil, fmt.Errorf("invalid original boot memory geometry")
	}
	switch mode {
	case InitialMemoryFixed:
		if base != minimum || minimum != maximum {
			return nil, fmt.Errorf("fixed boot requires equal original base and business bounds")
		}
		return []string{"-m", fmt.Sprintf("size=%dM", base/initialMemoryMiB)}, nil
	case InitialMemoryVirtio:
		if base == maximum {
			return nil, fmt.Errorf("virtio-mem boot requires an original hotplug backend")
		}
		return []string{"-m", fmt.Sprintf("size=%dM,slots=1,maxmem=%dM", base/initialMemoryMiB, maximum/initialMemoryMiB),
			"-object", fmt.Sprintf("memory-backend-ram,id=vmem0,size=%dM", (maximum-base)/initialMemoryMiB),
			"-device", "virtio-mem-pci,id=vm0,memdev=vmem0,node=0,block-size=8M,requested-size=0"}, nil
	default:
		return nil, fmt.Errorf("unknown original boot memory mode")
	}
}
