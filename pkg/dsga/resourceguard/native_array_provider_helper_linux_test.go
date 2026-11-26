//go:build linux

package resourceguard

import (
	"encoding/binary"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestNativeArrayProviderHelperIndependentHugeBudget(t *testing.T) {
	p := arrayPopulateFixture(t)
	c := p.Context
	c.ArrayProvider = "hugetlb"
	c.ArrayPageBytes = 2 << 20
	c.HugePoolUpperBytes = 16 << 20
	c.MemlockUpperBytes = 128 << 10
	c.HelperReserveBytes = 128 << 10
	c.ArraysMaxBytes = 128 << 10
	c.AddressSpaceMaxBytes = 16 << 20
	for i := range c.Files {
		c.Files[i].FileBytes = 8 << 20
		c.Files[i].Offset = 0
		c.Files[i].Length = 0
	}
	c.Files[1].Length = 8 << 20
	require.NoError(t, c.validate())
	p.Context = c
	b, err := p.wire()
	require.NoError(t, err)
	require.Equal(t, "NAPOP002", string(b[:8]))
	require.Equal(t, uint32(2), binary.LittleEndian.Uint32(b[8:12]))
	for i := 0; i < 4; i++ {
		require.Equal(t, uint32(2<<20), binary.LittleEndian.Uint32(b[96+4*i:100+4*i]))
	}
	c.ArrayProvider = ""
	require.Error(t, c.validate())
	c = p.Context
	c.ArrayPageBytes = 4096
	require.Error(t, c.validate())
	c = p.Context
	c.HugePoolUpperBytes = 2 << 20
	require.Error(t, c.validate())
	ranges := [4][2]uint64{}
	ranges[1] = [2]uint64{0x400000, 8 << 20}
	normal := arrayPopulateFilter(ranges)
	huge := arrayPopulateFilterFor(p.Context, ranges)
	require.Equal(t, len(normal)+19, len(huge))
	require.LessOrEqual(t, len(huge), 256)
}
