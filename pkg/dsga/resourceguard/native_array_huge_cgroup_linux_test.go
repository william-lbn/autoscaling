//go:build linux

package resourceguard

import (
	"errors"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"math"
	"strings"
	"testing"
)

func TestNativeArrayProviderHugeCgroupIndependentCounters(t *testing.T) {
	require.NoError(t, hugeArrayCountersFit(16, 12, 12))
	require.Error(t, hugeArrayCountersFit(16, 17, 0))
	require.Error(t, hugeArrayCountersFit(16, 0, 17))
	name, e := hugeArrayControlName(2048)
	require.NoError(t, e)
	require.Equal(t, "2MB", name)
	name, e = hugeArrayControlName(1048576)
	require.NoError(t, e)
	require.Equal(t, "1GB", name)
}
func TestNativeArrayProviderHugeCgroupWholePoolAndPartialWrites(t *testing.T) {
	_, _, command := fixtureGuard(t)
	l := command.limits()
	l.HugePools = []HugePool{{PageSizeKB: 2048, Pages: 8}, {PageSizeKB: 1048576, Pages: 0}}
	for _, mode := range []string{"whole-pool", "reserved-floor", "second-write-unknown", "readback-mismatch"} {
		t.Run(mode, func(t *testing.T) {
			values := map[string]uint64{}
			writes := 0
			read := func(path string, unlimited bool) (uint64, error) {
				if strings.HasSuffix(path, ".current") {
					if mode == "reserved-floor" && strings.Contains(path, "2MB.rsvd") {
						return 18 << 20, nil
					}
					return 0, nil
				}
				if v, ok := values[path]; ok {
					return v, nil
				}
				return math.MaxUint64, nil
			}
			write := func(path string, v uint64) error {
				writes++
				if mode == "second-write-unknown" && writes == 2 {
					return errors.New("kernel EIO after prior limit write")
				}
				values[path] = v
				if mode == "readback-mismatch" {
					values[path]++
				}
				return nil
			}
			e := hugeArrayWriteBounds(l, hugeArrayBoundIO{read, write})
			if mode == "whole-pool" {
				require.NoError(t, e)
				require.Equal(t, uint64(16<<20), values[pgCgroup+"/hugetlb.2MB.max"])
				require.Equal(t, uint64(0), values[pgCgroup+"/hugetlb.1GB.rsvd.max"])
			} else {
				require.Error(t, e)
				if mode == "reserved-floor" {
					require.Zero(t, writes)
				}
			}
		})
	}
}
func TestNativeArrayProviderHugeEvidencePreservesReservationDomain(t *testing.T) {
	_, _, command := fixtureGuard(t)
	l := command.limits()
	l.HugePools = []HugePool{{PageSizeKB: 2048, Pages: 8}}
	e := HugeArrayPoolsEvidence{ProtocolVersion: 1, PolicySHA256: strings.Repeat("ab", 32), CgroupDevice: command.Identity.CgroupDevice, CgroupInode: command.Identity.CgroupInode, PostgresGID: 1000, Pools: []HugeArrayHstateEvidence{{PageSizeKB: 2048, MaxBytes: 16 << 20, CurrentBytes: 8 << 20, ReservedMaxBytes: 16 << 20, ReservedCurrentBytes: 8 << 20, PoolPages: 8, FreePages: 4, ReservedPages: 2}}}
	require.NoError(t, e.validateFor(command.Identity, l))
	e.Pools[0].ReservedPages = 5
	require.Error(t, e.validateFor(command.Identity, l))
	e.Pools[0].ReservedPages = 2
	e.Pools[0].SurplusPages = 1
	require.Error(t, e.validateFor(command.Identity, l))
	require.Error(t, validateHugeArrayEvidencePresence([]byte(`{"huge_array_pools":null}`), nil))
	_ = control.Uint64(0)
}
