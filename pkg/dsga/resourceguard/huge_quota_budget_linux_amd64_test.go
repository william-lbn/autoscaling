//go:build linux && amd64

package resourceguard

import (
	"context"
	"encoding/json"
	"slices"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
)

// 仅构造原始内核观测模型。生产来源仍须同锁双采，且实测池与原阶段完全一致。
func hugeBudgetFacts(t *testing.T) normalInflightSourceFacts {
	t.Helper()
	f := normalInflightTestFacts(t)
	ref, err := LookupPhysicalKernelBuild(GuestHugePhysicalKernelProfileID)
	require.NoError(t, err)
	f.Build = ref
	f.Physical.KernelRelease, f.Physical.KernelNotesSHA256 = ref.KernelRelease, ref.KernelNotesSHA256
	f.HugeStatesZero = false
	f.GuestHugeHstates = []guestHugeInflightHstate{
		{2048, "1 4 2 1 0 0 4 0 0 4 0 0"},
		{1048576, "1 0 0 0 0 0 0 0 0 0 0 0"},
	}
	return f
}

func TestHugeQuotaBudgetOrdinaryReaderStillRequiresHeld(t *testing.T) {
	f := hugeBudgetFacts(t)
	low, _, err := f.guestHugePhysicalPools()
	require.NoError(t, err)
	high := slices.Clone(low)
	high[0].Pages = 11
	target := Command{HugePools: high, Revision: 2}
	r := &record{Bootstrap: &bootstrapRecord{Applied: true, Original: BootstrapCommand{Limits: Limits{HugePools: low}}},
		Original: &target, Held: &Command{Revision: 1, HugePools: low},
		NormalSplitQuota: &normalSplitQuotaStateReference{ProtocolVersion: 4, Command: target}}
	require.NoError(t, f.matchBudgetPoolStage(r, nil))
	require.Error(t, f.matchBudgetPoolStage(r, high))
	f.GuestHugeHstates[0].PoolABI = "1 11 9 1 0 0 4 0 0 4 0 0"
	require.Error(t, f.matchBudgetPoolStage(r, nil))
	require.NoError(t, f.matchBudgetPoolStage(r, high))
	require.Equal(t, low, r.Held.HugePools)
	for _, version := range []uint32{1, 3} {
		r.NormalSplitQuota.ProtocolVersion = version
		require.Error(t, f.matchBudgetPoolStage(r, high))
	}
	r.NormalSplitQuota.ProtocolVersion = 4
	r.NormalSplitQuota.Command.Revision++
	require.Error(t, f.matchBudgetPoolStage(r, high))
	r.NormalSplitQuota.Command = target
	r.Applied = true
	r.Held = &target
	require.NoError(t, f.matchBudgetPoolStage(r, nil))
	require.Error(t, f.matchBudgetPoolStage(r, low))
	require.Error(t, normalInflightTestFacts(t).matchBudgetPoolStage(r, high))
	f.GuestHugeHstates[0].PoolABI = "1 11 9 1 0 0 5 0 1 4 0 0"
	require.Error(t, f.matchBudgetPoolStage(r, high))
}

// 模型按原模板渲染完整 Runtime4，保留独立的启动池、目标池及封顶池。
func TestHugeQuotaBudgetOriginalSourceAndPending(t *testing.T) {
	d := guestPagePoolRuntimeFixture(t)
	src, err := d.Source()
	require.NoError(t, err)
	src.ProtocolVersion = 2
	src.Limits.HugePools[0].Pages = 4
	src.HugePoolCeiling = slices.Clone(src.Limits.HugePools)
	src.HugePoolCeiling[0].Pages = 12
	d.SourceJSON, err = json.Marshal(src)
	require.NoError(t, err)
	d.SourceSHA256 = runtimePolicyDigest(d.SourceJSON)
	a, err := LookupPhysicalKernelBuild(NormalSplitMetadataV1PhysicalKernelProfileID)
	require.NoError(t, err)
	b, err := LookupPhysicalKernelBuild(GuestHugePhysicalKernelProfileID)
	require.NoError(t, err)
	replace := strings.NewReplacer(a.ProfileID, b.ProfileID, a.KernelRelease, b.KernelRelease,
		a.KernelArtifactSHA256, b.KernelArtifactSHA256, a.KernelConfigSHA256, b.KernelConfigSHA256, a.KernelNotesSHA256, b.KernelNotesSHA256)
	d.PolicyTemplatesJSON = []byte(replace.Replace(string(d.PolicyTemplatesJSON)))
	d.PolicyTemplatesSHA256 = runtimePolicyDigest(d.PolicyTemplatesJSON)
	raw, assets := metadataWiringAssets(t, d)
	plan, err := DeriveRuntimeBootRequirements(raw, assets)
	require.NoError(t, err)
	in := initialPrebootGuestInputs{source: src, requirements: plan}
	boot := BootstrapCommand{Identity: Identity{VMUID: src.Config.VMUID, ComputeInstanceID: src.Config.ComputeInstanceID}, IssuerEpoch: src.IssuerEpoch, BudgetCommitmentID: src.BudgetCommitmentID, Limits: src.Limits}
	r := &record{Bootstrap: &bootstrapRecord{Applied: true, Original: boot, GuestPagePool: &bootstrapGuestPagePoolStage{Policy: plan.guestPagePool}}}
	old := src.Limits
	target := old
	target.HugePools = slices.Clone(old.HugePools)
	target.HugePools[0].Pages = 11
	require.NoError(t, hugeBudgetEndpoints(in, r, old, target, old.HugePools))
	require.Error(t, hugeBudgetEndpoints(in, r, old, target, target.HugePools))
	require.Error(t, hugeBudgetEndpoints(in, r, old, old, old.HugePools))
	require.Error(t, hugeBudgetEndpoints(in, r, target, old, old.HugePools))
	for _, change := range []func(*Limits){
		func(l *Limits) { l.HugePools[0].Pages = 13 },
		func(l *Limits) { l.HugePools[0].Pages = 0 },
		func(l *Limits) { l.HugePools[1].Pages = 1 },
		func(l *Limits) { l.OutsideUpperBytes++ },
		func(l *Limits) { l.MemoryMaxBytes++ },
	} {
		bad := target
		bad.HugePools = slices.Clone(target.HugePools)
		change(&bad)
		require.Error(t, hugeBudgetEndpoints(in, r, old, bad, old.HugePools))
	}
	c := Command{Revision: 1, HugePools: target.HugePools, MemoryMaxBytes: target.MemoryMaxBytes, OutsideUpperBytes: target.OutsideUpperBytes, SystemMemoryMaxBytes: target.SystemMemoryMaxBytes, PidsMaxTasks: target.PidsMaxTasks, AddressSpaceMaxBytes: target.AddressSpaceMaxBytes}
	r.Original = &c
	require.Error(t, hugeBudgetEndpoints(in, r, old, target, target.HugePools))
	r.NormalSplitQuota = &normalSplitQuotaStateReference{ProtocolVersion: 4, Command: c}
	require.NoError(t, hugeBudgetEndpoints(in, r, old, target, target.HugePools))
	require.Error(t, hugeBudgetEndpoints(in, r, old, target, src.HugePoolCeiling))
	r.Held, r.Applied = &c, true
	require.NoError(t, hugeBudgetEndpoints(in, r, old, target, target.HugePools))
	require.Error(t, hugeBudgetEndpoints(in, r, old, target, old.HugePools))
	require.NoError(t, hugeBudgetEndpoints(in, r, target, old, target.HugePools))
	in.source.ProtocolVersion = 1
	in.source.HugePoolCeiling = nil
	require.Error(t, hugeBudgetEndpoints(in, r, target, old, target.HugePools))
}

func TestHugeQuotaBudgetMeasuredPeakAndStableTarget(t *testing.T) {
	f := hugeBudgetFacts(t)
	cpu := uint64(f.Physical.PossibleCPUs)
	terms, err := normalInflightCalculateCPUFixed(f, f.Build, cpu)
	require.NoError(t, err)
	input := normalInflightPlanningInput{MaximumBytes: 64 << 30, NormalLeavesBytes: 512 << 20, SystemBytes: 128 << 20}
	plan, err := normalInflightPlanCPUFixed(f, input, f.Build, cpu)
	require.NoError(t, err)
	outside, err := qualificationOutside(input.SystemBytes, plan, terms)
	require.NoError(t, err)
	pools, _, err := f.guestHugePhysicalPools()
	require.NoError(t, err)
	low := Limits{MemoryMaxBytes: control.Uint64(plan.ConditionalNormalTargetBytes) + (64 << 10),
		OutsideUpperBytes: outside.TotalBytes + (64 << 10), SystemMemoryMaxBytes: control.Uint64(input.SystemBytes), HugePools: pools}
	high := low
	high.HugePools = slices.Clone(pools)
	high.HugePools[0].Pages = 11
	lo, err := low.TotalUpperBytes()
	require.NoError(t, err)
	hi, err := high.TotalUpperBytes()
	require.NoError(t, err)
	require.Less(t, hi, input.MaximumBytes)
	project := func(from, to Limits, guest, vm uint64) (normalQuotaBudget, error) {
		return hugeBudgetProjection(f, terms, cpu, input, from, to, control.Uint64(guest), control.Uint64(vm))
	}
	grow, err := project(low, high, hi, hi)
	require.NoError(t, err)
	require.Equal(t, control.Uint64(plan.TotalRequiredBytes+(14<<20)), grow.physicalUpperBytes)
	require.Equal(t, outside.TotalBytes, grow.outsideUpperBytes)
	// 校验收缩后观测仍产生与收缩前相同的目标预算，旧池峰值不能提前退账。
	shrink, err := project(high, low, hi, lo)
	require.NoError(t, err)
	require.Equal(t, control.Uint64(plan.TotalRequiredBytes), shrink.physicalUpperBytes)
	f.GuestHugeHstates[0].PoolABI = "1 11 9 1 0 0 4 0 0 4 0 0"
	again, err := project(low, high, hi, hi)
	require.NoError(t, err)
	require.Equal(t, grow, again)
	again, err = project(high, low, hi, lo)
	require.NoError(t, err)
	require.Equal(t, shrink, again)
	for _, pair := range [][2]uint64{{hi - 1, lo}, {hi, lo - 1}, {input.MaximumBytes + 1, lo}, {hi, input.MaximumBytes + 1}} {
		got, e := project(high, low, pair[0], pair[1])
		require.Error(t, e)
		require.Zero(t, got)
	}
	_, err = project(low, high, hi-1, hi)
	require.Error(t, err)
	bad := high
	bad.OutsideUpperBytes = outside.TotalBytes - 1
	_, err = project(low, bad, hi, hi)
	require.Error(t, err)
	bad = high
	bad.MemoryMaxBytes = control.Uint64(plan.ConditionalNormalTargetBytes - 1)
	_, err = project(low, bad, hi, hi)
	require.Error(t, err)
	f.GuestHugeHstates[0].PoolABI = "1 8 5 1 0 0 4 0 0 4 0 0"
	_, err = project(low, high, hi, hi)
	require.Error(t, err)
}

// 收缩后 VM 的可用内存已不能容纳原峰值。只有同一事务的完成态才能据此做终态复证。
func TestHugeQuotaBudgetAfterSettledShrink(t *testing.T) {
	f := newPhysicalQuotaFixture(t, false)
	for step := 0; step < 2; step++ {
		require.NoError(t, f.q.move(context.Background(), step))
	}
	low, err := f.q.target.TotalUpperBytes()
	require.NoError(t, err)
	high, err := f.q.old.TotalUpperBytes()
	require.NoError(t, err)
	require.Less(t, low, high)
	f.e.GuestMemTotalBytes = control.Uint64(low)
	seen, err := f.q.observe(false)
	require.NoError(t, err)
	p := hugeQuotaProgress{transition: &hugeQuotaTransition{Original: f.q.old, PolicySHA256: f.q.policy}, count: 4, observed: seen}
	target := f.q.target
	c := Command{Identity: f.q.id, Revision: 2, MemoryMaxBytes: target.MemoryMaxBytes,
		OutsideUpperBytes: target.OutsideUpperBytes, HugePools: target.HugePools,
		AddressSpaceMaxBytes: target.AddressSpaceMaxBytes, SystemMemoryMaxBytes: target.SystemMemoryMaxBytes,
		PidsMaxTasks: target.PidsMaxTasks}
	v := NormalQuotaEnvelope{ProtocolVersion: 2, Phase: "online-released-shrink", Command: c, PGResponse: &control.ControlResponse{}}
	v.PGRequest.Kind = control.Shrink
	r := record{Identity: f.q.id, Original: &c, Held: &c, Applied: true, NormalSplitQuota: &normalSplitQuotaStateReference{ProtocolVersion: 4, Command: c}}
	start, err := p.budgetStart(&r, v, f.e)
	require.NoError(t, err)
	require.Equal(t, target, start)
	for _, pending := range []int{0, 1, 2, 3, 4} {
		x := p
		x.count = pending
		staged := r
		staged.Applied = false
		before, e := x.budgetStart(&staged, v, f.e)
		require.NoError(t, e)
		require.Equal(t, f.q.old, before)
	}
	for _, change := range []func(*record, *hugeQuotaProgress, *Evidence){
		func(r *record, _ *hugeQuotaProgress, _ *Evidence) { r.Held = nil },
		func(r *record, _ *hugeQuotaProgress, _ *Evidence) { a := *r.Original; a.Revision++; r.Original = &a },
		func(r *record, _ *hugeQuotaProgress, _ *Evidence) {
			a := *r.NormalSplitQuota
			a.ProtocolVersion = 3
			r.NormalSplitQuota = &a
		},
		func(_ *record, p *hugeQuotaProgress, _ *Evidence) { p.count = 3 },
		func(_ *record, p *hugeQuotaProgress, _ *Evidence) { p.observed.Step = 1 },
		func(_ *record, p *hugeQuotaProgress, _ *Evidence) { p.observed.Actual.HugeArrayPools = nil },
		func(_ *record, _ *hugeQuotaProgress, e *Evidence) { e.GuestMemTotalBytes-- },
		func(_ *record, _ *hugeQuotaProgress, e *Evidence) {
			a := *e.HugeArrayPools
			a.Pools = slices.Clone(a.Pools)
			a.Pools[0].ReservedMaxBytes += 2 << 20
			e.HugeArrayPools = &a
		},
	} {
		cur, x, physical := r, p, f.e
		change(&cur, &x, &physical)
		_, e := x.budgetStart(&cur, v, physical)
		require.ErrorIs(t, e, ErrUnknown)
	}
	require.Len(t, f.writes, 3)
}
