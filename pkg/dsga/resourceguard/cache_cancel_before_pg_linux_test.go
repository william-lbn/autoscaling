//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"reflect"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
)

// 协议/真实私有文件 WAL 夹具，不是平台 Source 或物理释放资格。
func cacheCancelBeforePGFixture(t *testing.T, command *Command) (NormalQuotaEnvelope, NormalQuotaEnvelope) {
	t.Helper()
	peak := cacheQuotaProtocolFixture(t)
	// 通用 peak 复用了旧 Shrink 的历史基线；本组验证已停止 LFC、尚未
	// 派发 PG 的 Grow 取消。只改本次请求方向，保留原 PG 快照与旧终态，
	// 不把历史提交改写成当前 Grow 的 commit，也不放宽生产拒门。
	peak.PGRequest.Kind = control.Grow
	if command != nil {
		peak.Command = cloneCommand(*command)
		q := peak.PGRequest
		q.Key.Instance.VMUID, q.Key.Instance.ComputeInstanceID = command.Identity.VMUID, command.Identity.ComputeInstanceID
		q.Key.IssuerEpoch, q.BudgetCommitmentID = command.IssuerEpoch, command.BudgetCommitmentID
		peak.PGRequest = q
		snapshot := peak.PGFence.Observed
		snapshot.Instance, snapshot.IssuerFloorEpoch = q.Key.Instance, q.Key.IssuerEpoch
		peak.PGFence.RequestedInstance, peak.PGFence.RequestedEpoch = q.Key.Instance, q.Key.IssuerEpoch
		peak.PGFence.Observed = snapshot
		peak.CacheQuota.Provider.Observed = &snapshot
		peak.CacheQuota.LFCRequest.Key, peak.CacheQuota.LFCRequest.BudgetCommitmentID = q.Key, q.BudgetCommitmentID
		peak.CacheQuota.LFCObserved.Observed.IssuerFloorEpoch = q.Key.IssuerEpoch
	}
	require.NoError(t, peak.Validate())
	v := cloneNormalQuota(peak)
	v.Phase = CacheCancelBeforePGRetainParentPhase
	c := cloneCommand(peak.Command)
	v.CacheQuota.CancelPeak = &c
	v.Command.Revision++
	l := v.CacheQuota.LFCRequest
	l.StepOrdinal++
	l.FromLimitBytes, l.ToLimitBytes = peak.CacheQuota.LFCObserved.Observed.SharedLimitBytes, 0
	v.CacheQuota.LFCRequest = l
	digest, err := l.ContextSHA256()
	require.NoError(t, err)
	state := &v.CacheQuota.LFCObserved
	state.Disposition, state.Phase = "applied", "applied"
	state.Original, state.Requested = &l, &l
	state.OriginalContextSHA256, state.RequestedContextSHA256 = &digest, &digest
	state.Observed.SharedLimitBytes, state.Observed.OriginalCurrent = 0, true
	require.NoError(t, v.Validate())
	return peak, v
}

func TestCacheCancelBeforePGWireRetainsOriginalParentAndRejectsRelease(t *testing.T) {
	peak, v := cacheCancelBeforePGFixture(t, nil)
	raw, err := json.Marshal(v)
	require.NoError(t, err)
	var decoded NormalQuotaEnvelope
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, v, decoded)
	for name, mutate := range map[string]func(*NormalQuotaEnvelope){
		"wrong-kind":            func(v *NormalQuotaEnvelope) { v.PGRequest.Kind = control.Shrink },
		"parent-credit":         func(v *NormalQuotaEnvelope) { v.Command.MemoryMaxBytes -= 64 << 10 },
		"outside-credit":        func(v *NormalQuotaEnvelope) { v.Command.OutsideUpperBytes -= 64 << 10 },
		"missing-original-peak": func(v *NormalQuotaEnvelope) { v.CacheQuota.CancelPeak = nil },
		"other-revision":        func(v *NormalQuotaEnvelope) { v.Command.Revision++ },
		"lfc-not-zero":          func(v *NormalQuotaEnvelope) { v.CacheQuota.LFCRequest.ToLimitBytes = 1 << 20 },
		"old-io":                func(v *NormalQuotaEnvelope) { v.CacheQuota.LFCObserved.Observed.SynchronousIOScopes++ },
		"old-reference":         func(v *NormalQuotaEnvelope) { v.CacheQuota.LFCObserved.Observed.DescriptorReferences++ },
		"huge-guest": func(v *NormalQuotaEnvelope) {
			v.CacheQuota.GuestPagePoolStageSHA256 = physicalDigest([]byte("other-stage"))
		},
		"native-generation":   func(v *NormalQuotaEnvelope) { v.CacheQuota.Provider.Observed.CapacityGeneration++ },
		"invented-pg-receipt": func(v *NormalQuotaEnvelope) { v.PGResponse = &control.ControlResponse{} },
	} {
		t.Run(name, func(t *testing.T) {
			changed := cloneNormalQuota(v)
			mutate(&changed)
			require.Error(t, changed.Validate())
		})
	}
	ordinary := cloneNormalQuota(peak)
	ordinary.CacheQuota.CancelPeak = &peak.Command
	require.Error(t, ordinary.Validate(), "old reserve/settle does not gain a new interpretation")
	original, err := json.Marshal(peak.CacheQuota)
	require.NoError(t, err)
	require.NotContains(t, string(original), "cancel_peak")
	var object map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(original, &object))
	object["cancel_peak"] = json.RawMessage("null")
	null, err := json.Marshal(object)
	require.NoError(t, err)
	var context NormalCacheQuotaContext
	require.Error(t, json.Unmarshal(null, &context))
}

func TestCacheCancelBeforePGFixtureKeepsOriginalPGGenerationAndTerminalHead(t *testing.T) {
	peak, cancel := cacheCancelBeforePGFixture(t, nil)
	require.Equal(t, control.Grow, peak.PGRequest.Kind)
	require.Equal(t, peak.PGRequest, cancel.PGRequest)
	require.Equal(t, peak.PGFence, cancel.PGFence)
	require.Nil(t, peak.PGResponse)
	require.Nil(t, cancel.PGResponse, "before-PG cancellation cannot invent a new native commit")
	require.Equal(t, peak.PGFence.Observed.HighBuffers, cancel.PGRequest.TargetBuffers)
	require.Equal(t, peak.PGFence.Observed.CapacityGeneration, cancel.PGRequest.ExpectedCapacityGeneration)
	require.Equal(t, peak.PGFence.Observed, *cancel.CacheQuota.Provider.Observed)
	require.NotNil(t, cancel.PGFence.Observed.Operation)
	require.Equal(t, control.Shrink, cancel.PGFence.Observed.Operation.Kind, "prior terminal operation stays unchanged")
	require.Equal(t, control.Committed, cancel.PGFence.Observed.Operation.Phase)
	require.NotEqual(t, cancel.PGRequest.Key, cancel.PGFence.Observed.Operation.Key)
}

func cacheCancelOriginalFixture(t *testing.T) (*quotaFixture, NormalQuotaEnvelope, normalSplitQuotaAuthorization) {
	t.Helper()
	f := cacheQuotaFixture(t, true)
	peak, v := cacheCancelBeforePGFixture(t, &f.auth.original.Command)
	request, err := json.Marshal(peak.PGRequest)
	require.NoError(t, err)
	f.auth.original.PGRequestSHA256 = physicalDigest(request)
	f.auth.original.CacheAllocation.AllocationPlanSHA256 = peak.CacheQuota.LFCRequest.AllocationPlanSHA256
	_, err = f.run(context.Background(), f.auth, "apply", normalSplitQuotaDiskIO())
	require.NoError(t, err)
	s, err := lockState(context.Background(), f.f.dir)
	require.NoError(t, err)
	entry, err := json.Marshal(normalQuotaStoredEnvelope{ProtocolVersion: 1, Envelope: peak, FromBudgetCommitmentID: peak.Command.BudgetCommitmentID})
	require.NoError(t, err)
	require.NoError(t, s.createPhysicalFile(normalQuotaEnvelopeName(peak.Command), entry))
	s.close()
	next := f.auth
	next.original.Original = cloneSplit(f.k.snapshot)
	next.original.Command = cloneCommand(v.Command)
	next.original.TargetArraysBytes = next.original.Original.Arrays.MemoryMaxBytes
	c := *next.original.CacheAllocation
	c.Phase, c.TargetPrivateBytes = "cancel-before-pg-retain-parent", c.PrivateBaseFloorBytes
	next.original.CacheAllocation = &c
	require.NoError(t, next.original.validate())
	expected := next.original
	next.check = func(ctx context.Context, s *lockedState, _ *record, want normalSplitQuotaOriginal) error {
		if ctx.Err() != nil || !reflect.DeepEqual(want, expected) {
			return ErrUnknown
		}
		_, err := normalCacheCancelPeakLocked(s, v, expected.Original)
		return err
	}
	return f, v, next
}

func TestCacheCancelBeforePGUsesCompleteOriginalSourceJournal(t *testing.T) {
	f, v, next := cacheCancelOriginalFixture(t)
	s, err := lockState(context.Background(), f.f.dir)
	require.NoError(t, err)
	defer s.close()
	prior, err := normalCacheCancelPeakLocked(s, v, next.original.Original)
	require.NoError(t, err)
	require.Equal(t, f.auth.original, prior)
	for name, mutate := range map[string]func(*NormalQuotaEnvelope){
		"foreign-plan": func(v *NormalQuotaEnvelope) {
			l := v.CacheQuota.LFCRequest
			l.AllocationPlanSHA256 = physicalDigest([]byte("foreign-plan"))
			digest, err := l.ContextSHA256()
			require.NoError(t, err)
			v.CacheQuota.LFCRequest = l
			v.CacheQuota.LFCObserved.Original, v.CacheQuota.LFCObserved.Requested = &l, &l
			v.CacheQuota.LFCObserved.OriginalContextSHA256, v.CacheQuota.LFCObserved.RequestedContextSHA256 = &digest, &digest
		},
		"foreign-peak":     func(v *NormalQuotaEnvelope) { v.CacheQuota.CancelPeak.Revision += 2; v.Command.Revision += 2 },
		"foreign-provider": func(v *NormalQuotaEnvelope) { v.CacheQuota.Provider.Cost.NormalMainAndArraysUpperBytes++ },
	} {
		t.Run(name, func(t *testing.T) {
			changed := cloneNormalQuota(v)
			mutate(&changed)
			require.NoError(t, changed.Validate(), "foreign source remains a structurally complete original-context claim")
			_, err := normalCacheCancelPeakLocked(s, changed, next.original.Original)
			require.ErrorIs(t, err, ErrUnknown)
		})
	}
	changed := cloneSplit(next.original.Original)
	changed.Private.Inode++
	_, err = normalCacheCancelPeakLocked(s, v, changed)
	require.ErrorIs(t, err, ErrUnknown)
}

func TestCacheCancelBeforePGActualActorRetainsArraysAndParent(t *testing.T) {
	f, _, next := cacheCancelOriginalFixture(t)
	before := cloneSplit(f.k.snapshot)
	f.k.quotaWrites = nil
	out, err := f.run(context.Background(), next, "apply", normalSplitQuotaDiskIO())
	require.NoError(t, err)
	require.Equal(t, []string{"private"}, f.k.quotaWrites)
	require.Equal(t, next.original.CacheAllocation.PrivateBaseFloorBytes, out.Private.MemoryMaxBytes)
	require.Equal(t, before.Arrays.MemoryMaxBytes, out.Arrays.MemoryMaxBytes)
	require.Equal(t, before.Parent.MemoryMaxBytes, out.Parent.MemoryMaxBytes)
	require.NoError(t, f.gate(t))
	_, err = f.run(context.Background(), next, "observe", normalSplitQuotaDiskIO())
	require.NoError(t, err)
	require.Equal(t, []string{"private"}, f.k.quotaWrites)
}

func TestCacheCancelBeforePGPostEffectStaysUnknownUntilExactReplay(t *testing.T) {
	f, _, next := cacheCancelOriginalFixture(t)
	before := cloneSplit(f.k.snapshot)
	f.k.quotaWrites, f.k.failAfter = nil, "private"
	_, err := f.run(context.Background(), next, "apply", normalSplitQuotaDiskIO())
	require.ErrorIs(t, err, ErrUnknown)
	require.Equal(t, next.original.CacheAllocation.TargetPrivateBytes, f.k.snapshot.Private.MemoryMaxBytes)
	require.Equal(t, before.Arrays.MemoryMaxBytes, f.k.snapshot.Arrays.MemoryMaxBytes)
	require.Equal(t, before.Parent.MemoryMaxBytes, f.k.snapshot.Parent.MemoryMaxBytes)
	require.ErrorIs(t, f.gate(t), ErrUnknown)
	for _, mode := range []string{"apply", "observe"} {
		_, err = f.run(context.Background(), next, mode, normalSplitQuotaDiskIO())
		require.ErrorIs(t, err, ErrUnknown)
		require.Equal(t, []string{"private"}, f.k.quotaWrites)
	}
	f.k.failAfter = ""
	_, err = f.run(context.Background(), next, "replay", normalSplitQuotaDiskIO())
	require.NoError(t, err)
	require.Equal(t, []string{"private"}, f.k.quotaWrites, "a possibly executed original private cap must not write twice")
	require.NoError(t, f.gate(t))
}

func TestCacheCancelBeforePGFactoryCannotLowerNormalOrArrays(t *testing.T) {
	f, v, next := cacheCancelOriginalFixture(t)
	p := f.f.in.policy
	p.ProtocolVersion, p.MemoryOriginProtocolVersion = 5, 2
	p.PhysicalProfileID, p.PrivateBaseFloorBytes = NormalSplitMetadataV1PhysicalKernelProfileID, 64<<20
	require.NoError(t, p.validate())
	target, original, err := normalCacheQuotaPrivateTarget(v, p, next.original.Original)
	require.NoError(t, err)
	require.Equal(t, p.PrivateBaseFloorBytes, target)
	require.Equal(t, "cancel-before-pg-retain-parent", original.Phase)
	var registry arrayRegistryWireRequest
	for i, fact := range v.CacheQuota.Provider.Cost.Arrays {
		registry.Ranges[i] = arrayRegistryWireRange{Page: uint64(fact.GranuleBytes), Element: 64, Mapped: 1 << 30}
	}
	arrays, err := normalCacheQuotaArrayTarget(v, registry, 64<<10, next.original.Original.Arrays.MemoryMaxBytes)
	require.NoError(t, err)
	require.Equal(t, next.original.Original.Arrays.MemoryMaxBytes, arrays, "logical old-SB cost does not refund the paid A envelope")
	_, err = normalCacheQuotaArrayTarget(v, registry, 64<<10, 64<<10)
	require.Error(t, err, "the original retained A still must cover all actual array responsibility and helper reserve")
	changed := next.original
	copy := *changed.CacheAllocation
	changed.CacheAllocation = &copy
	changed.Command.MemoryMaxBytes -= 64 << 10
	require.Error(t, changed.validate())
	changed = next.original
	changed.TargetArraysBytes -= 64 << 10
	require.Error(t, changed.validate())
}

func TestCacheCancelBeforePGChargedPrivateBytesKeepTheOriginalPeak(t *testing.T) {
	f, _, next := cacheCancelOriginalFixture(t)
	before := cloneSplit(f.k.snapshot)
	f.k.quotaWrites = nil
	f.k.snapshot.Private.MemoryCurrentBytes = next.original.CacheAllocation.TargetPrivateBytes + (64 << 10)
	f.k.snapshot.Parent.MemoryCurrentBytes += f.k.snapshot.Private.MemoryCurrentBytes - before.Private.MemoryCurrentBytes
	_, err := f.run(context.Background(), next, "apply", normalSplitQuotaDiskIO())
	require.ErrorIs(t, err, ErrUnknown)
	require.Empty(t, f.k.quotaWrites)
	require.Equal(t, before.Private.MemoryMaxBytes, f.k.snapshot.Private.MemoryMaxBytes)
	require.Equal(t, before.Arrays.MemoryMaxBytes, f.k.snapshot.Arrays.MemoryMaxBytes)
	require.Equal(t, before.Parent.MemoryMaxBytes, f.k.snapshot.Parent.MemoryMaxBytes)
	require.ErrorIs(t, f.gate(t), ErrUnknown)
}
