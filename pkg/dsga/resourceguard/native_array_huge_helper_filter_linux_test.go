//go:build linux

package resourceguard

import (
	"github.com/stretchr/testify/require"
	"golang.org/x/sys/unix"
	"testing"
)

func TestNativeArrayProviderHelperExactFallocateProperties(t *testing.T) {
	p := arrayPopulateFixture(t)
	c := p.Context
	c.ArrayProvider = "hugetlb"
	c.ArrayPageBytes = 2 << 20
	c.HugePoolUpperBytes = 16 << 20
	c.MemlockUpperBytes = 128 << 10
	c.AddressSpaceMaxBytes = 8 << 20
	c.HelperReserveBytes = 256 << 10
	c.ArraysMaxBytes = 256 << 10
	for i := range c.Files {
		c.Files[i].FileBytes = 8 << 20
		c.Files[i].Offset = 0
		c.Files[i].Length = 0
	}
	c.Files[1].Length = 4 << 20
	require.NoError(t, c.validate())
	ranges := [4][2]uint64{}
	ranges[1] = [2]uint64{0x400000, 4 << 20}
	program := arrayPopulateFilterFor(c, ranges)
	args := [6]uint64{6, 0, 0, 4 << 20}
	require.Equal(t, uint32(0x7fff0000), arrayPopulateEvaluate(t, program, unix.SYS_FALLOCATE, args, 0xc000003e))
	for _, bad := range [][6]uint64{{7, 0, 0, 4 << 20}, {6, 2, 0, 4 << 20}, {6, 0, 2 << 20, 4 << 20}, {6, 0, 0, 2 << 20}, {6 + (1 << 32), 0, 0, 4 << 20}, {6, 0, 1 << 32, 4 << 20}, {6, 0, 0, (4 << 20) + (1 << 32)}} {
		require.Equal(t, uint32(0x50001), arrayPopulateEvaluate(t, program, unix.SYS_FALLOCATE, bad, 0xc000003e))
	}
}
