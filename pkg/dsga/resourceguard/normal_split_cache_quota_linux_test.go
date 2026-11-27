//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

type cacheQuotaFixtureKernel struct{ *quotaFixtureKernel }

func (k *cacheQuotaFixtureKernel) normalSplitCacheQuotaWrite(name string, expected normalSplitNode, target control.Uint64) error {
	if name != "private" {
		return k.normalSplitQuotaWrite(name, expected, target)
	}
	k.mu.Lock()
	defer k.mu.Unlock()
	n := k.snapshot.Private
	if n == nil || !splitSameNode(*n, expected) {
		return ErrUnknown
	}
	k.quotaWrites = append(k.quotaWrites, name)
	n.MemoryMaxBytes = target
	if k.failAfter == name {
		return fmt.Errorf("injected post-effect private write")
	}
	return nil
}
func cacheQuotaFixture(t *testing.T, reserve bool) *quotaFixture {
	f := newQuotaFixture(t)
	f.f.g.kernel = &cacheQuotaFixtureKernel{f.k}
	c := &normalSplitCacheQuotaOriginal{ProtocolVersion: 3, Phase: "settle-exact", PrivateBaseFloorBytes: 64 << 20, TargetPrivateBytes: 96 << 20, AllocationPlanSHA256: strings.Repeat("ef", 32)}
	if reserve {
		c.Phase = "reserve-peak"
		c.TargetPrivateBytes = 160 << 20
		f.auth.original.TargetArraysBytes = 96 << 20
		f.auth.original.Command.MemoryMaxBytes = 576 << 20
	}
	f.auth.original.CacheAllocation = c
	require.NoError(t, f.auth.original.validate())
	return f
}
func TestPANActualThreeDomainOrderAndLegacyPrivateRejection(t *testing.T) {
	for _, reserve := range []bool{false, true} {
		t.Run(fmt.Sprint(reserve), func(t *testing.T) {
			f := cacheQuotaFixture(t, reserve)
			out, e := f.run(context.Background(), f.auth, "apply", normalSplitQuotaDiskIO())
			require.NoError(t, e)
			require.Equal(t, f.auth.original.CacheAllocation.TargetPrivateBytes, out.Private.MemoryMaxBytes)
			require.Equal(t, f.auth.original.TargetArraysBytes, out.Arrays.MemoryMaxBytes)
			require.Equal(t, f.auth.original.Command.MemoryMaxBytes, out.Parent.MemoryMaxBytes)
			want := []string{"private", "arrays", "normal"}
			if reserve {
				want = []string{"normal", "private", "arrays"}
			}
			require.Equal(t, want, f.k.quotaWrites)
			require.NoError(t, f.gate(t))
			writes := len(f.k.quotaWrites)
			_, e = f.run(context.Background(), f.auth, "observe", normalSplitQuotaDiskIO())
			require.NoError(t, e)
			require.Len(t, f.k.quotaWrites, writes)
		})
	}
	k := &linuxKernel{}
	require.Error(t, k.normalSplitQuotaWrite("private", normalSplitNode{}, 64<<20), "old v1 is not a private-cap API")
}
func TestPANPostEffectUnknownOnlyExactReplay(t *testing.T) {
	for _, point := range []string{"private", "arrays", "normal"} {
		t.Run(point, func(t *testing.T) {
			f := cacheQuotaFixture(t, false)
			f.k.failAfter = point
			_, e := f.run(context.Background(), f.auth, "apply", normalSplitQuotaDiskIO())
			require.ErrorIs(t, e, ErrUnknown)
			writes := len(f.k.quotaWrites)
			require.ErrorIs(t, f.gate(t), ErrUnknown)
			for _, mode := range []string{"apply", "observe"} {
				_, e = f.run(context.Background(), f.auth, mode, normalSplitQuotaDiskIO())
				require.ErrorIs(t, e, ErrUnknown)
				require.Len(t, f.k.quotaWrites, writes)
			}
			changed := f.auth
			copy := *changed.original.CacheAllocation
			copy.AllocationPlanSHA256 = strings.Repeat("bc", 32)
			changed.original.CacheAllocation = &copy
			_, e = f.run(context.Background(), changed, "replay", normalSplitQuotaDiskIO())
			require.ErrorIs(t, e, ErrUnknown)
			require.Len(t, f.k.quotaWrites, writes)
			f.k.failAfter = ""
			out, e := f.run(context.Background(), f.auth, "replay", normalSplitQuotaDiskIO())
			require.NoError(t, e)
			require.Equal(t, f.auth.original.CacheAllocation.TargetPrivateBytes, out.Private.MemoryMaxBytes)
			require.Equal(t, []string{"private", "arrays", "normal"}, f.k.quotaWrites, "already-applied step never writes twice")
			require.NoError(t, f.gate(t))
		})
	}
}
func TestPANVisibleCompleteDoesNotReplaceDurability(t *testing.T) {
	f := cacheQuotaFixture(t, false)
	disk := normalSplitQuotaDiskIO()
	realSync := disk.syncDir
	disk.syncDir = func(s *lockedState) error {
		if _, e := os.Stat(filepath.Join(f.f.dir, normalSplitQuotaName(normalSplitQuotaKey(f.auth.original), "complete"))); e == nil {
			return errors.New("injected completion fsync failure")
		}
		return realSync(s)
	}
	_, e := f.run(context.Background(), f.auth, "apply", disk)
	require.ErrorIs(t, e, ErrUnknown)
	require.ErrorIs(t, f.gate(t), ErrUnknown)
	writes := len(f.k.quotaWrites)
	_, e = f.run(context.Background(), f.auth, "observe", normalSplitQuotaDiskIO())
	require.ErrorIs(t, e, ErrUnknown)
	require.Len(t, f.k.quotaWrites, writes)
	_, e = f.run(context.Background(), f.auth, "replay", normalSplitQuotaDiskIO())
	require.NoError(t, e)
	require.Len(t, f.k.quotaWrites, writes)
	require.NoError(t, f.gate(t))
}
func TestPANRejectsMixedPeakMissingCoverageAndPrivateFloor(t *testing.T) {
	for name, mutate := range map[string]func(*normalSplitQuotaOriginal){
		"floor":        func(v *normalSplitQuotaOriginal) { v.CacheAllocation.TargetPrivateBytes = 32 << 20 },
		"mixed-settle": func(v *normalSplitQuotaOriginal) { v.CacheAllocation.TargetPrivateBytes = 160 << 20 },
		"miss-force-counter": func(v *normalSplitQuotaOriginal) {
			v.Command.MemoryMaxBytes = v.CacheAllocation.TargetPrivateBytes + v.TargetArraysBytes
		},
		"missing-plan": func(v *normalSplitQuotaOriginal) { v.CacheAllocation.AllocationPlanSHA256 = "" },
		"old-version":  func(v *normalSplitQuotaOriginal) { v.CacheAllocation.ProtocolVersion = 1 },
	} {
		t.Run(name, func(t *testing.T) {
			f := cacheQuotaFixture(t, false)
			mutate(&f.auth.original)
			require.Error(t, f.auth.original.validate())
			_, e := f.run(context.Background(), f.auth, "apply", normalSplitQuotaDiskIO())
			require.ErrorIs(t, e, ErrUnknown)
			require.Empty(t, f.k.quotaWrites)
		})
	}
}
