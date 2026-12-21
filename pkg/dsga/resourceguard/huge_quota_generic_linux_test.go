//go:build linux

package resourceguard

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"
)

// 复用两种已落盘夹具。整池启动三阶段、资源文件锁、quota 日志和持久见证
// 走原实现。仅模拟内核读数和普通域写入，禁止回退到整池写者。
type genericPoolKernel struct {
	*handoffFixtureKernel
	reads, normalWrites, fullWrites int
	onRead                          func(int, *Evidence) error
}

func (k *genericPoolKernel) Read(c Command) (Evidence, error) {
	e, err := k.handoffFixtureKernel.Read(c)
	k.reads++
	if err == nil && k.onRead != nil {
		err = k.onRead(k.reads, &e)
	}
	return e, err
}

func (k *genericPoolKernel) Apply(Command) error {
	k.fullWrites++
	return ErrUnknown
}

func (k *genericPoolKernel) applyNormalBoundsOnly(l Limits) error {
	k.normalWrites++
	k.snapshot.Parent.MemoryMaxBytes = l.MemoryMaxBytes
	return nil
}

func newGenericPoolFixture(t *testing.T) (*handoffFixture, *genericPoolKernel, Command) {
	t.Helper()
	f := newHandoffFixture(t)
	start, _, boot := newGuestPoolActorFixture(t)
	_, err := runBootstrapPreSystem(t, start, boot, false, false)
	require.NoError(t, err)
	r := f.state(t)
	r.Bootstrap = readBootstrapPreSystemRecord(t, start).Bootstrap
	require.NoError(t, r.validate(r.Identity))
	g := f.q.f.g
	require.NoError(t, g.withRecord(context.Background(), func(_ *record, s *lockedState) error { return s.save(r) }))
	k := &genericPoolKernel{handoffFixtureKernel: f.k}
	g.kernel = k
	c := cloneCommand(f.q.auth.original.Command)
	c.BudgetCommitmentID = boot.BudgetCommitmentID
	c.MemoryMaxBytes = boot.Limits.MemoryMaxBytes
	c.HugePools = append([]HugePool(nil), boot.Limits.HugePools...)
	require.Equal(t, boot.Limits, c.limits())
	final := r.Bootstrap.GuestPagePool.FinalObserved
	actual := &k.fixtureKernel.e
	actual.HugePools = append([]HugePool(nil), final.HugePools...)
	actual.WholePoolUpperBytes = final.WholePoolUpperBytes
	actual.HugeArrayPools = final.HugeArrayPools
	e, err := k.handoffFixtureKernel.Read(c)
	require.NoError(t, err)
	require.NoError(t, r.genericActual(e, boot.Limits))
	t.Cleanup(func() { require.Zero(t, k.fullWrites) })
	return f, k, c
}

func TestHugeQuotaGenericRejectsPoolChangeBeforeFirstQuota(t *testing.T) {
	ctx := context.Background()
	f, k, c := newGenericPoolFixture(t)
	g := f.q.f.g
	first := f.state(t)
	for _, change := range []func(*Command){
		func(v *Command) { v.HugePools[0].Pages++ },
		func(v *Command) { v.HugePools[0].Pages-- },
		func(v *Command) { v.HugePools[0].Pages--; v.MemoryMaxBytes += 1 << 20 },
	} {
		bad := cloneCommand(c)
		change(&bad)
		require.NoError(t, bad.Validate())
		_, err := g.Apply(ctx, bad)
		require.Error(t, err)
		require.Equal(t, first, f.state(t))
	}
	require.Zero(t, k.normalWrites)
	// 首次 quota 前原普通内存扩容仍可达，重复签收不能再写。
	c.MemoryMaxBytes += 1 << 20
	_, err := g.Apply(ctx, c)
	require.NoError(t, err)
	_, err = g.Apply(ctx, c)
	require.NoError(t, err)
	held := f.state(t)
	require.Equal(t, &c, held.Held)
	next := cloneCommand(c)
	next.Revision++
	next.MemoryMaxBytes -= 1 << 20
	_, err = g.Apply(ctx, next)
	require.ErrorIs(t, err, ErrUnsafeNormalDecrease)
	next.MemoryMaxBytes = c.MemoryMaxBytes
	next.HugePools[0].Pages--
	_, err = g.Apply(ctx, next)
	require.Error(t, err)
	require.Equal(t, held, f.state(t))
	require.Equal(t, 1, k.normalWrites)
}

func TestHugeQuotaGenericNeverRepairsDrift(t *testing.T) {
	ctx := context.Background()
	f, k, c := newGenericPoolFixture(t)
	before := f.state(t)
	c.MemoryMaxBytes += 1 << 20
	for _, change := range []func(*Evidence){
		func(e *Evidence) { e.HugeArrayPools = nil },
		func(e *Evidence) { e.HugePools[0].Pages-- },
		func(e *Evidence) { e.HugeArrayPools.Pools[0].MaxBytes-- },
		func(e *Evidence) { e.HugeArrayPools.Pools[0].ReservedMaxBytes-- },
		func(e *Evidence) { e.HugeArrayPools.PostgresGID++ },
		func(e *Evidence) { e.HugeArrayPools.PolicySHA256 = physicalDigest([]byte("foreign")) },
	} {
		k.onRead = func(_ int, e *Evidence) error {
			p := *e.HugeArrayPools
			p.Pools = append([]HugeArrayHstateEvidence(nil), p.Pools...)
			e.HugeArrayPools = &p
			change(e)
			return nil
		}
		_, err := f.q.f.g.Apply(ctx, c)
		require.ErrorIs(t, err, ErrUnknown)
		require.Equal(t, before, f.state(t))
	}
	// 意图落盘后才出现的漂移同样不能借扩容纠正，必须保留原未知。
	k.reads = 0
	k.onRead = func(n int, e *Evidence) error {
		if n == 2 {
			e.HugeArrayPools = nil
		}
		return nil
	}
	_, err := f.q.f.g.Apply(ctx, c)
	require.ErrorIs(t, err, ErrUnknown)
	pending := f.state(t)
	require.False(t, pending.Applied)
	require.Equal(t, &c, pending.Original)
	_, err = f.q.f.g.ReplayOriginal(ctx, c)
	require.ErrorIs(t, err, ErrUnknown)
	require.Equal(t, pending, f.state(t))
	require.Zero(t, k.normalWrites)
}

func TestHugeQuotaGenericReplayRenewsMetadataWitness(t *testing.T) {
	ctx := context.Background()
	f, k, base := newGenericPoolFixture(t)
	g := f.q.f.g
	v := &f.q.auth.original
	v.Command = cloneCommand(base)
	v.Command.HugePools[0].Pages--
	v.TargetArraysBytes = v.Original.Arrays.MemoryMaxBytes
	a := &k.fixtureKernel.e
	v.HugeTransition = &hugeQuotaTransition{Original: base.limits(), PolicySHA256: a.HugeArrayPools.PolicySHA256}
	require.NoError(t, v.validate())
	steps := 0
	f.q.auth.hugeMove = func(_ context.Context, step int) error {
		require.Equal(t, steps, step)
		steps++
		h := &a.HugeArrayPools.Pools[0]
		if step == 0 {
			h.MaxBytes -= 2 << 20
			h.ReservedMaxBytes = h.MaxBytes
		} else {
			h.PoolPages--
			h.FreePages--
			a.HugePools[0].Pages--
			a.WholePoolUpperBytes -= 2 << 20
		}
		return nil
	}
	_, err := f.run(ctx, f.q.auth, "apply", normalQuotaHandoffDiskIO())
	require.NoError(t, err)
	quota := f.state(t)
	require.EqualValues(t, 4, quota.NormalSplitQuota.ProtocolVersion)
	metadata := cloneCommand(v.Command)
	metadata.Revision++
	metadata.BudgetCommitmentID = "same-pool-new-budget"
	k.reads = 0
	k.onRead = func(n int, _ *Evidence) error {
		if n == 2 {
			return ErrUnknown // 同额意图已持久化，最终读回失答。
		}
		return nil
	}
	_, err = g.Apply(ctx, metadata)
	require.ErrorIs(t, err, ErrUnknown)
	pending := f.state(t)
	require.False(t, pending.Applied)
	require.Equal(t, &metadata, pending.Original)
	require.Equal(t, quota.Held, pending.Held)
	_, err = g.Observe(ctx, metadata)
	require.ErrorIs(t, err, ErrUnknown)
	fresh := &Guard{config: g.config, kernel: k}
	_, err = fresh.ReplayOriginal(ctx, metadata)
	require.ErrorIs(t, err, ErrUnknown)
	require.Equal(t, pending, f.state(t))
	_, err = g.ReplayOriginal(ctx, metadata)
	require.NoError(t, err)
	view, err := g.InspectState(ctx)
	require.NoError(t, err)
	require.Equal(t, &metadata, view.Held)
	confirmed, err := view.ConfirmedLimits()
	require.NoError(t, err)
	require.Equal(t, metadata.limits(), confirmed)
	require.Equal(t, quota.NormalSplitQuota, f.state(t).NormalSplitQuota)
	_, err = g.Observe(ctx, metadata)
	require.NoError(t, err)
	_, err = fresh.InspectState(ctx)
	require.ErrorIs(t, err, ErrUnknown)
	require.Zero(t, k.normalWrites)
	require.Equal(t, 2, steps)
}
