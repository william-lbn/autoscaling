//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
)

// 原 flock、canonical 文件、hash 链、fsync、state rename 和 fence 均真实；
// 内核/PG/完整 Source 为明确组件夹具，不授予生产 normal/释放资格。
type cacheCancelRecoveryKernel struct {
	*handoffFixtureKernel
	forbidWrites  bool
	writeAttempts int
}

func (k *cacheCancelRecoveryKernel) normalSplitCacheQuotaWrite(name string, expected normalSplitNode, target control.Uint64) error {
	k.writeAttempts++
	if k.forbidWrites {
		return errors.New("metadata recovery attempted a kernel write")
	}
	if name != "private" {
		return k.handoffFixtureKernel.normalSplitQuotaWrite(name, expected, target)
	}
	raw, err := os.ReadFile(filepath.Join(k.dir, "state.json"))
	if err != nil {
		return err
	}
	var r record
	if json.Unmarshal(raw, &r) != nil || r.Applied || r.NormalSplitQuota == nil || r.Original == nil || !reflect.DeepEqual(*r.Original, k.expected) {
		return errors.New("private effect preceded original Root pending intent")
	}
	return (&cacheQuotaFixtureKernel{k.quotaFixtureKernel}).normalSplitCacheQuotaWrite(name, expected, target)
}

func (k *cacheCancelRecoveryKernel) Apply(c Command) error {
	k.writeAttempts++
	if k.forbidWrites {
		return errors.New("metadata recovery attempted generic Apply")
	}
	return k.handoffFixtureKernel.Apply(c)
}

func cacheCancelRecoveryFixture(t *testing.T, point string) (*handoffFixture, *cacheCancelRecoveryKernel, normalSplitQuotaAuthorization, NormalQuotaEnvelope) {
	t.Helper()
	f := newHandoffFixture(t)
	k := &cacheCancelRecoveryKernel{handoffFixtureKernel: f.k}
	f.q.f.g.kernel = k
	peak := f.q.auth
	peak.original.Command.MemoryMaxBytes = peak.original.Original.Parent.MemoryMaxBytes
	peak.original.TargetArraysBytes = peak.original.Original.Arrays.MemoryMaxBytes
	peak.original.CacheAllocation = &normalSplitCacheQuotaOriginal{ProtocolVersion: 3, Phase: "reserve-peak",
		PrivateBaseFloorBytes: 64 << 20, TargetPrivateBytes: peak.original.Original.Private.MemoryMaxBytes,
		AllocationPlanSHA256: strings.Repeat("ab", 32)}
	p, cancel := cacheCancelBeforePGFixture(t, &peak.original.Command)
	request, err := json.Marshal(p.PGRequest)
	require.NoError(t, err)
	peak.original.PGRequestSHA256 = physicalDigest(request)
	peak.original.CacheAllocation.AllocationPlanSHA256 = p.CacheQuota.LFCRequest.AllocationPlanSHA256
	peakExpected := peak.original
	peak.check = func(ctx context.Context, _ *lockedState, _ *record, want normalSplitQuotaOriginal) error {
		if ctx.Err() != nil || !reflect.DeepEqual(want, peakExpected) {
			return ErrUnknown
		}
		return nil
	}
	f.k.expected = peak.original.Command
	_, err = f.run(context.Background(), peak, "apply", normalQuotaHandoffDiskIO())
	require.NoError(t, err)
	f.q.auth = peak
	next := peak
	next.original.Original = cloneSplit(f.k.snapshot)
	next.original.Command = cloneCommand(cancel.Command)
	next.original.TargetArraysBytes = next.original.Original.Arrays.MemoryMaxBytes
	allocation := *peak.original.CacheAllocation
	allocation.Phase, allocation.TargetPrivateBytes = "cancel-before-pg-retain-parent", allocation.PrivateBaseFloorBytes
	next.original.CacheAllocation = &allocation
	require.NoError(t, next.original.validate())
	expected := next.original
	next.check = func(ctx context.Context, s *lockedState, _ *record, want normalSplitQuotaOriginal) error {
		if ctx.Err() != nil || !reflect.DeepEqual(want, expected) {
			return ErrUnknown
		}
		_, err := normalCacheCancelPeakLocked(s, cancel, expected.Original)
		return err
	}
	f.k.expected = next.original.Command
	s, err := lockState(context.Background(), f.q.f.dir)
	require.NoError(t, err)
	for _, envelope := range []NormalQuotaEnvelope{p, cancel} {
		raw, err := json.Marshal(normalQuotaStoredEnvelope{ProtocolVersion: 1, Envelope: envelope, FromBudgetCommitmentID: p.Command.BudgetCommitmentID})
		require.NoError(t, err)
		require.NoError(t, s.createPhysicalFile(normalQuotaEnvelopeName(envelope.Command), raw))
	}
	s.close()
	disk := normalQuotaHandoffDiskIO()
	if point == "private-post-effect" {
		k.failAfter = "private"
	}
	if strings.HasPrefix(point, "before-") {
		stage := strings.TrimPrefix(point, "before-")
		create := disk.quota.create
		disk.quota.create = func(s *lockedState, name string, raw []byte) error {
			if name == normalSplitQuotaName(normalSplitQuotaKey(next.original), stage) {
				return errors.New("injected missing stage acknowledgement")
			}
			return create(s, name, raw)
		}
	}
	_, err = f.run(context.Background(), next, "apply", disk)
	require.ErrorIs(t, err, ErrUnknown)
	k.failAfter = ""
	require.False(t, f.state(t).Applied)
	return f, k, next, cancel
}

func cacheCancelRecoveryCount(t *testing.T, f *handoffFixture, v normalSplitQuotaOriginal) int {
	t.Helper()
	s, err := lockState(context.Background(), f.q.f.dir)
	require.NoError(t, err)
	defer s.close()
	_, n, _, err := normalSplitQuotaRead(s, normalSplitQuotaKey(v))
	require.NoError(t, err)
	return n
}

func TestCacheCancelTakeoverConfirmsActualTargetsWithoutKernelReplay(t *testing.T) {
	for _, point := range []string{"private-post-effect", "before-first-applied", "before-second-applied", "before-third-applied", "before-complete"} {
		t.Run(point, func(t *testing.T) {
			f, k, auth, _ := cacheCancelRecoveryFixture(t, point)
			original := auth.original.Command
			peak := cloneCommand(*f.state(t).Held)
			require.Less(t, cacheCancelRecoveryCount(t, f, auth.original), normalSplitQuotaCompleteCount(auth.original))
			require.Equal(t, auth.original.CacheAllocation.TargetPrivateBytes, k.snapshot.Private.MemoryMaxBytes)
			oldGuard := f.q.f.g
			f.q.f.g = &Guard{config: oldGuard.config, kernel: k}
			_, err := f.q.f.g.FenceBound(context.Background(), original.Identity, original.IssuerEpoch+1)
			require.NoError(t, err)
			writes := k.writeAttempts
			k.forbidWrites = true
			_, err = f.run(context.Background(), auth, "replay", normalQuotaHandoffDiskIO())
			require.ErrorIs(t, err, ErrUnknown, "new floor cannot replay old kernel writes")
			_, err = f.run(context.Background(), auth, "recover", normalQuotaHandoffDiskIO())
			require.NoError(t, err)
			require.Equal(t, writes, k.writeAttempts)
			require.Equal(t, normalSplitQuotaCompleteCount(auth.original), cacheCancelRecoveryCount(t, f, auth.original))
			r := f.state(t)
			require.True(t, r.Applied)
			require.Equal(t, original, *r.Original)
			require.Equal(t, original, *r.Held)
			require.Equal(t, original.IssuerEpoch+1, r.Floor)
			require.Equal(t, peak.MemoryMaxBytes, r.Held.MemoryMaxBytes)
			require.Equal(t, peak.OutsideUpperBytes, r.Held.OutsideUpperBytes)
			require.Equal(t, peak.HugePools, r.Held.HugePools)
			_, err = f.run(context.Background(), auth, "observe", normalQuotaHandoffDiskIO())
			require.NoError(t, err)
			require.Equal(t, writes, k.writeAttempts)
		})
	}
}

func TestCacheCancelTakeoverMetadataRequiresHigherFenceAndExactTarget(t *testing.T) {
	for _, point := range []string{"unfenced", "private-still-peak", "private-charged", "parent-drift", "arrays-drift", "private-inode", "helper-active", "changed-source", "no-original-prefix", "no-envelope", "changed-envelope", "foreign-partial"} {
		t.Run(point, func(t *testing.T) {
			f, k, auth, envelope := cacheCancelRecoveryFixture(t, "private-post-effect")
			if point != "unfenced" {
				_, err := f.q.f.g.FenceBound(context.Background(), auth.original.Command.Identity, auth.original.Command.IssuerEpoch+1)
				require.NoError(t, err)
			}
			switch point {
			case "private-still-peak":
				k.snapshot.Private.MemoryMaxBytes = auth.original.Original.Private.MemoryMaxBytes
			case "private-charged":
				k.snapshot.Private.MemoryCurrentBytes = auth.original.CacheAllocation.TargetPrivateBytes + (64 << 10)
			case "parent-drift":
				k.snapshot.Parent.MemoryMaxBytes -= 64 << 10
			case "arrays-drift":
				k.snapshot.Arrays.MemoryMaxBytes -= 64 << 10
			case "private-inode":
				k.snapshot.Private.Inode++
			case "helper-active":
				k.snapshot.Arrays.Empty = false
			case "changed-source":
				auth.original.SourceSHA256 = strings.Repeat("ef", 32)
			case "no-original-prefix":
				require.NoError(t, os.Remove(filepath.Join(f.q.f.dir, normalSplitQuotaName(normalSplitQuotaKey(auth.original), "pending"))))
			case "no-envelope":
				require.NoError(t, os.Remove(filepath.Join(f.q.f.dir, normalQuotaEnvelopeName(envelope.Command))))
			case "changed-envelope":
				raw, err := os.ReadFile(filepath.Join(f.q.f.dir, normalQuotaEnvelopeName(envelope.Command)))
				require.NoError(t, err)
				require.NoError(t, os.WriteFile(filepath.Join(f.q.f.dir, normalQuotaEnvelopeName(envelope.Command)), append(raw, '\n'), 0600))
			case "foreign-partial":
				foreign := auth.original
				foreign.Command = cloneCommand(foreign.Command)
				foreign.Command.Revision++
				raw, err := json.Marshal(normalSplitQuotaEntry{3, normalSplitQuotaEntryScope(foreign), "pending", foreign, ""})
				require.NoError(t, err)
				s, err := lockState(context.Background(), f.q.f.dir)
				require.NoError(t, err)
				require.NoError(t, s.createPhysicalFile(normalSplitQuotaName(normalSplitQuotaKey(foreign), "pending"), raw))
				s.close()
			}
			k.forbidWrites = true
			writes := k.writeAttempts
			before, err := os.ReadFile(filepath.Join(f.q.f.dir, "state.json"))
			require.NoError(t, err)
			_, err = f.run(context.Background(), auth, "recover", normalQuotaHandoffDiskIO())
			require.ErrorIs(t, err, ErrUnknown)
			after, err := os.ReadFile(filepath.Join(f.q.f.dir, "state.json"))
			require.NoError(t, err)
			require.Equal(t, before, after)
			require.Equal(t, writes, k.writeAttempts)
			require.False(t, f.state(t).Applied)
		})
	}
}

func TestCacheCancelTakeoverMetadataDurabilityFailureKeepsOriginalUnknown(t *testing.T) {
	for _, point := range []string{"tail-create", "tail-visible-before-ack", "tail-file-sync", "tail-dir-sync", "state-save", "state-final-sync"} {
		t.Run(point, func(t *testing.T) {
			f, k, auth, _ := cacheCancelRecoveryFixture(t, "private-post-effect")
			_, err := f.q.f.g.FenceBound(context.Background(), auth.original.Command.Identity, auth.original.Command.IssuerEpoch+1)
			require.NoError(t, err)
			k.forbidWrites = true
			writes := k.writeAttempts
			disk := normalQuotaHandoffDiskIO()
			create := disk.quota.create
			first := normalSplitQuotaName(normalSplitQuotaKey(auth.original), "first-applied")
			if point == "tail-create" || point == "tail-visible-before-ack" {
				disk.quota.create = func(s *lockedState, name string, raw []byte) error {
					if name == first {
						if point == "tail-visible-before-ack" {
							require.NoError(t, create(s, name, raw))
						}
						return fmt.Errorf("injected %s", point)
					}
					return create(s, name, raw)
				}
			}
			if point == "tail-file-sync" {
				sync := disk.quota.syncFile
				disk.quota.syncFile = func(s *lockedState, name string) error {
					if name == first {
						return errors.New("injected tail file fsync failure")
					}
					return sync(s, name)
				}
			}
			if point == "tail-dir-sync" {
				sync := disk.quota.syncDir
				disk.quota.syncDir = func(s *lockedState) error {
					if _, err := os.Stat(filepath.Join(f.q.f.dir, first)); err == nil {
						return errors.New("injected tail directory fsync failure")
					}
					return sync(s)
				}
			}
			if point == "state-save" {
				disk.save = func(*lockedState, *record) error { return errors.New("injected Root Applied state save failure") }
			}
			if point == "state-final-sync" {
				disk.syncState = func(*lockedState) error { return errors.New("injected Root Applied fsync failure") }
			}
			_, err = f.run(context.Background(), auth, "recover", disk)
			require.ErrorIs(t, err, ErrUnknown)
			require.Equal(t, writes, k.writeAttempts)
			_, err = f.run(context.Background(), auth, "observe", normalQuotaHandoffDiskIO())
			require.ErrorIs(t, err, ErrUnknown, "visible metadata cannot replace successful fsync")
			_, err = f.run(context.Background(), auth, "recover", normalQuotaHandoffDiskIO())
			require.NoError(t, err)
			require.Equal(t, writes, k.writeAttempts)
			require.Equal(t, auth.original.Command, *f.state(t).Original)
			require.Equal(t, auth.original.Command, *f.state(t).Held)
		})
	}
}
