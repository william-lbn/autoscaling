//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

// 复用原锁和文件事务。只模拟物理动作及其授权，不操作真实大页池。
func newHugeWALFixture(t *testing.T, shrink bool) *quotaFixture {
	t.Helper()
	f := newQuotaFixture(t)
	v := &f.auth.original
	v.Command.MemoryMaxBytes = v.Original.Parent.MemoryMaxBytes
	v.TargetArraysBytes = v.Original.Arrays.MemoryMaxBytes
	v.Command.HugePools = []HugePool{{PageSizeKB: 2048, Pages: 5}, {PageSizeKB: 1048576}}
	old := v.Command.limits()
	old.HugePools = append([]HugePool(nil), old.HugePools...)
	old.HugePools[0].Pages = 4
	if shrink {
		old.HugePools, v.Command.HugePools = v.Command.HugePools, old.HugePools
	}
	v.HugeTransition = &hugeQuotaTransition{Original: old, PolicySHA256: strings.Repeat("87", 32)}
	require.NoError(t, v.validate())
	require.Equal(t, 4, normalSplitQuotaCompleteCount(*v))
	return f
}

func readHugeWAL(t *testing.T, f *quotaFixture, count int) {
	t.Helper()
	s, err := lockState(context.Background(), f.f.dir)
	require.NoError(t, err)
	defer s.close()
	v, n, w, err := normalSplitQuotaRead(s, normalSplitQuotaKey(f.auth.original))
	require.NoError(t, err)
	require.Equal(t, count, n)
	if count > 0 {
		require.Equal(t, f.auth.original, v)
		ref, err := normalQuotaReference(v)
		require.NoError(t, err)
		require.Equal(t, uint32(4), ref.ProtocolVersion)
		require.Equal(t, ref.IntentSHA256, w.SHA[0])
	}
	require.Empty(t, f.k.quotaWrites)
}

func TestHugeQuotaWALOrderAndReplay(t *testing.T) {
	for _, shrink := range []bool{false, true} {
		for lost := 0; lost < 2; lost++ {
			t.Run(fmt.Sprintf("shrink=%t/lost=%d", shrink, lost), func(t *testing.T) {
				f := newHugeWALFixture(t, shrink)
				disk := normalSplitQuotaDiskIO()
				key := normalSplitQuotaKey(f.auth.original)
				var calls, effects []int
				// 第一次丢失写后确认。重放可复读已经生效的原步骤，不得重复写。
				f.auth.hugeMove = func(_ context.Context, step int) error {
					calls = append(calls, step)
					require.Contains(t, []int{0, 1}, step)
					var entry normalSplitQuotaEntry
					raw := splitFile(t, f.f, normalSplitQuotaName(key, normalSplitQuotaStages[step]))
					require.NoError(t, json.Unmarshal(raw, &entry))
					require.Equal(t, "original-normal-split-quota-v4", entry.Scope)
					require.Equal(t, normalSplitQuotaStages[step], entry.Stage)
					if len(effects) == step+1 {
						return nil
					}
					require.Len(t, effects, step)
					effects = append(effects, step)
					if step == lost {
						return ErrUnknown
					}
					return nil
				}
				ctx := context.Background()
				_, err := f.run(ctx, f.auth, "apply", disk)
				require.ErrorIs(t, err, ErrUnknown)
				readHugeWAL(t, f, lost+1)
				require.ErrorIs(t, f.gate(t), ErrUnknown)
				for _, mode := range []string{"observe", "apply"} {
					_, err = f.run(ctx, f.auth, mode, disk)
					require.ErrorIs(t, err, ErrUnknown)
				}
				changed := f.auth
				h := *changed.original.HugeTransition
				h.PolicySHA256 = strings.Repeat("98", 32)
				changed.original.HugeTransition = &h
				_, err = f.run(ctx, changed, "replay", disk)
				require.ErrorIs(t, err, ErrUnknown)
				require.Len(t, calls, lost+1)
				for _, mode := range []string{"replay", "observe", "apply", "replay"} {
					out, err := f.run(ctx, f.auth, mode, disk)
					require.NoError(t, err)
					require.Equal(t, f.auth.original.Original, out)
				}
				require.Equal(t, []int{0, lost, 1}, calls)
				require.Equal(t, []int{0, 1}, effects)
				readHugeWAL(t, f, 4)
				require.NoError(t, f.gate(t))
			})
		}
	}
}

func TestHugeQuotaWALBoundaries(t *testing.T) {
	for _, fault := range []string{"pending", "first-applied", "complete", "sync-dir", "replaced", "authorization", "topology"} {
		t.Run(fault, func(t *testing.T) {
			f := newHugeWALFixture(t, false)
			ctx := context.Background()
			disk := normalSplitQuotaDiskIO()
			syncFile, syncDir := disk.syncFile, disk.syncDir
			key := normalSplitQuotaKey(f.auth.original)
			disk.syncFile = func(s *lockedState, name string) error {
				if name == normalSplitQuotaName(key, fault) {
					return ErrUnknown
				}
				return syncFile(s, name)
			}
			disk.syncDir = func(s *lockedState) error {
				switch fault {
				case "sync-dir":
					return ErrUnknown
				case "replaced":
					// 即使字节一致，换了文件也不能沿用旧同步见证。
					path := filepath.Join(f.f.dir, normalSplitQuotaName(key, "pending"))
					raw, err := os.ReadFile(path)
					require.NoError(t, err)
					require.NoError(t, os.WriteFile(path+".tmp", raw, 0600))
					require.NoError(t, os.Rename(path+".tmp", path))
				}
				return syncDir(s)
			}
			var calls []int
			f.auth.hugeMove = func(_ context.Context, step int) error {
				calls = append(calls, step)
				if fault == "topology" {
					f.k.snapshot.Private.Inode++
				}
				return nil
			}
			f.auth.check = func(context.Context, *lockedState, *record, normalSplitQuotaOriginal) error {
				if fault == "authorization" && len(calls) > 0 {
					return ErrUnknown
				}
				return nil
			}
			_, err := f.run(ctx, f.auth, "apply", disk)
			require.ErrorIs(t, err, ErrUnknown)
			require.ErrorIs(t, f.gate(t), ErrUnknown)
			switch fault {
			case "complete":
				readHugeWAL(t, f, 4)
				_, err = f.run(ctx, f.auth, "observe", normalSplitQuotaDiskIO())
				require.ErrorIs(t, err, ErrUnknown)
				_, err = f.run(ctx, f.auth, "replay", normalSplitQuotaDiskIO())
				require.NoError(t, err)
				require.NoError(t, f.gate(t))
				require.Equal(t, []int{0, 1}, calls)
			case "first-applied":
				readHugeWAL(t, f, 2)
				require.Equal(t, []int{0}, calls)
			case "authorization", "topology":
				readHugeWAL(t, f, 1)
				require.Equal(t, []int{0}, calls)
			default:
				readHugeWAL(t, f, 1)
				require.Empty(t, calls)
			}
		})
	}
}

func TestHugeQuotaWALRejectsDrift(t *testing.T) {
	for _, fault := range []string{"missing", "legacy", "cache", "mixed", "policy", "unchanged", "other-pool", "parent", "arrays", "outside", "gap"} {
		t.Run(fault, func(t *testing.T) {
			f := newHugeWALFixture(t, false)
			if fault == "cache" {
				f = cacheQuotaFixture(t, true)
			}
			v := &f.auth.original
			f.auth.hugeMove = func(context.Context, int) error {
				t.Fatal("unexpected physical operation")
				return ErrUnknown
			}
			mode := "apply"
			switch fault {
			case "missing":
				f.auth.hugeMove = nil
			case "legacy":
				v.HugeTransition = nil
			case "mixed":
				v.CacheAllocation = &normalSplitCacheQuotaOriginal{ProtocolVersion: 3, Phase: "reserve-peak",
					PrivateBaseFloorBytes: v.Original.Private.MemoryMaxBytes, TargetPrivateBytes: v.Original.Private.MemoryMaxBytes,
					AllocationPlanSHA256: strings.Repeat("56", 32)}
			case "policy":
				v.HugeTransition.PolicySHA256 = ""
			case "unchanged":
				v.Command.HugePools[0].Pages--
			case "other-pool":
				v.Command.HugePools[1].Pages++
			case "parent":
				v.Command.MemoryMaxBytes += 64 << 10
			case "arrays":
				v.TargetArraysBytes += 64 << 10
			case "outside":
				v.Command.OutsideUpperBytes += 64 << 10
			case "gap":
				require.Error(t, normalSplitQuotaMatches(*v, v.Original, false, true))
				mode = "replay"
			}
			_, err := f.run(context.Background(), f.auth, mode, normalSplitQuotaDiskIO())
			require.ErrorIs(t, err, ErrUnknown)
			readHugeWAL(t, f, 0)
		})
	}
}

func TestHugeQuotaWALHandoffLostReply(t *testing.T) {
	ctx := context.Background()
	f := newHandoffFixture(t)
	// 复用完整的零池、普通域和最终池三份启动事实，不能只放一个空指针。
	start, actor, boot := newGuestPoolActorFixture(t)
	_, err := runBootstrapPreSystem(t, start, boot, false, false)
	require.NoError(t, err)
	r := f.state(t)
	r.Bootstrap = readBootstrapPreSystemRecord(t, start).Bootstrap
	v := &f.q.auth.original
	held := cloneCommand(v.Command)
	held.MemoryMaxBytes = boot.Limits.MemoryMaxBytes
	held.HugePools = append([]HugePool(nil), boot.Limits.HugePools...)
	require.Equal(t, boot.Limits, held.limits())
	r.Original, r.Held, r.Applied = &held, &held, true
	require.NoError(t, r.validate(r.Identity))
	require.NoError(t, f.q.f.g.withRecord(ctx, func(_ *record, s *lockedState) error { return s.save(r) }))

	v.Command = cloneCommand(held)
	v.Command.Revision++
	v.Command.HugePools[0].Pages++
	v.TargetArraysBytes = v.Original.Arrays.MemoryMaxBytes
	v.HugeTransition = &hugeQuotaTransition{Original: held.limits(), PolicySHA256: actor.source.native.PolicySHA256}
	require.NoError(t, v.validate())
	ref, err := normalQuotaReference(*v)
	require.NoError(t, err)
	require.Equal(t, uint32(4), ref.ProtocolVersion)

	actual := func(l Limits) {
		actor.completeActual(l, l.HugePools)
		e := &f.k.fixtureKernel.e
		e.HugePools = append([]HugePool(nil), l.HugePools...)
		e.WholePoolUpperBytes = 0
		for _, p := range l.HugePools {
			e.WholePoolUpperBytes += p.PageSizeKB * 1024 * p.Pages
		}
		e.HugeArrayPools = actor.e.HugeArrayPools
	}
	actual(held.limits())
	var calls []int
	f.q.auth.check = func(_ context.Context, s *lockedState, current *record, want normalSplitQuotaOriginal) error {
		original, count, _, err := normalSplitQuotaRead(s, normalSplitQuotaKey(want))
		if err != nil || !hugeQuotaStepAllowed(count, len(calls)) {
			return ErrUnknown
		}
		return hugeQuotaCheckPrefix(current, want.Command, want.HugeTransition, original, count)
	}
	f.q.auth.hugeMove = func(_ context.Context, step int) error {
		pending := f.state(t)
		require.NoError(t, pending.validate(r.Identity))
		require.False(t, pending.Applied)
		require.Equal(t, &held, pending.Held)
		require.Equal(t, ref, pending.NormalSplitQuota)
		require.Equal(t, len(calls), step)
		calls = append(calls, step)
		if step == 1 {
			actual(v.Command.limits())
		}
		return nil
	}
	disk := normalQuotaHandoffDiskIO()
	save := disk.save
	disk.save = func(s *lockedState, next *record) error {
		if err := save(s, next); err != nil {
			return err
		}
		if next.Applied {
			return ErrUnknown // 已可见但交接回执丢失。
		}
		return nil
	}
	_, err = f.run(ctx, f.q.auth, "apply", disk)
	require.ErrorIs(t, err, ErrUnknown)
	readHugeWAL(t, f.q, 4)
	visible := f.state(t)
	require.Equal(t, uint32(3), visible.Version)
	require.Equal(t, ref, visible.NormalSplitQuota)
	require.Equal(t, &v.Command, visible.Held)
	visible.Bootstrap.GuestPagePool = nil
	require.Error(t, visible.validate(r.Identity))
	_, err = f.view(t)
	require.ErrorIs(t, err, ErrUnknown)
	_, err = f.run(ctx, f.q.auth, "observe", normalQuotaHandoffDiskIO())
	require.ErrorIs(t, err, ErrUnknown)
	_, err = f.run(ctx, f.q.auth, "recover", normalQuotaHandoffDiskIO())
	require.NoError(t, err)
	view, err := f.view(t)
	require.NoError(t, err)
	confirmed, err := view.ConfirmedLimits()
	require.NoError(t, err)
	require.Equal(t, v.Command.limits(), confirmed)
	require.Equal(t, []int{0, 1}, calls)
	require.Empty(t, f.k.quotaWrites)
}
