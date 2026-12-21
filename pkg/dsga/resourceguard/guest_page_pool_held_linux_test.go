//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"slices"
	"testing"

	"github.com/stretchr/testify/require"
)

// 仅内核和只读来源使用模型。复用 Runtime4 计划推导、日志锁和公开读回入口。
func TestGuestPagePoolStageHeldReadback(t *testing.T) {
	ctx := context.Background()
	g, base, boot, held := systemFixture(t)
	d := guestPagePoolRuntimeFixture(t)
	src, err := d.Source()
	require.NoError(t, err)
	src.Config.VMUID, src.Config.ComputeInstanceID = base.id.VMUID, base.id.ComputeInstanceID
	src.ProtocolVersion = 2
	src.Limits.HugePools[0].Pages = 4
	src.HugePoolCeiling = slices.Clone(src.Limits.HugePools)
	src.HugePoolCeiling[0].Pages = 12
	d.SourceJSON, err = json.Marshal(src)
	require.NoError(t, err)
	d.SourceSHA256 = runtimePolicyDigest(d.SourceJSON)
	raw, assets := metadataWiringAssets(t, d)
	plan, err := DeriveRuntimeBootRequirements(raw, assets)
	require.NoError(t, err)
	boot.Limits, boot.BudgetCommitmentID = src.Limits, src.BudgetCommitmentID
	g.config.ExecutionModel = src.Config.ExecutionModel
	kernel := &preSystemFixtureKernel{fixtureKernel: base}
	k := &guestPoolActorKernel{
		bootstrapPreSystemFixtureKernel: &bootstrapPreSystemFixtureKernel{preSystemFixtureKernel: kernel},
		source: &guestPagePoolBootstrapSource{source: src, plan: plan,
			earlySHA: physicalDigest([]byte("fixture early")),
			native:   nativeBirthSourceBinding{PolicySHA256: physicalDigest(assets["dsga-native-birth.json"])}},
	}
	g.kernel = k
	k.e.GuestMemTotalBytes = 1 << 30
	k.e.AddressSpace = &AddressSpaceEvidence{Irreversible: true}
	k.snapshot.System = SystemEvidence{Scope: SystemChargedScope, MemoryMaxBytes: src.Limits.SystemMemoryMaxBytes, PID1Member: true}
	sample := func(l Limits, final bool) Evidence {
		t.Helper()
		require.NoError(t, k.applyFixture(l))
		k.completeActual(l, l.HugePools)
		k.source.current = *k.snapshot.GuestPagePool
		if !final {
			k.e.HugeArrayPools = nil
		}
		e, err := k.ReadBounds(boot.Identity, l)
		require.NoError(t, err)
		return e
	}
	initial := src.Limits
	initial.HugePools = slices.Clone(src.Limits.HugePools)
	initial.HugePools[0].Pages = 0
	// 旧版运行环境返回空来源，不能补造启动阶段。
	source := k.source
	k.source = nil
	missing, err := guestPagePoolOriginalInputs(k, nil, boot)
	require.NoError(t, err)
	require.Nil(t, missing)
	k.source = source
	normal := sample(initial, false)
	zero := k.source.current
	_, err = guestPagePoolOriginalInputs(k, nil, boot)
	require.NoError(t, err)
	final := sample(boot.Limits, true)
	stage := &bootstrapGuestPagePoolStage{
		ProtocolVersion: 1, Scope: "original-bootstrap-full-source-guest-pool-stage-v1",
		Policy: plan.guestPagePool, OriginalBootstrapSHA256: guestPagePoolBootstrapSHA(boot),
		EarlyZeroSHA256: k.source.earlySHA, InitialActual: zero, NormalObserved: &normal, FinalObserved: &final,
	}
	r := &record{Version: 1, Identity: boot.Identity, Floor: boot.IssuerEpoch,
		Bootstrap: &bootstrapRecord{Original: boot, Applied: true, SystemPlacementObserved: true, GuestPagePool: stage}}
	save := func() {
		t.Helper()
		require.NoError(t, r.validate(boot.Identity))
		s, err := lockState(ctx, g.config.StateDir)
		require.NoError(t, err)
		defer s.close()
		require.NoError(t, s.save(r))
	}
	reject := func() {
		t.Helper()
		got, err := g.ReadGuestPagePoolStage(ctx)
		require.ErrorIs(t, err, ErrUnknown)
		require.Zero(t, got)
	}
	save()
	before, err := g.ReadGuestPagePoolStage(ctx)
	require.NoError(t, err)
	require.EqualValues(t, 4, before.Actual.HugePools[0].Pages)

	held.MemoryMaxBytes, held.OutsideUpperBytes = src.Limits.MemoryMaxBytes, src.Limits.OutsideUpperBytes
	held.PidsMaxTasks, held.AddressSpaceMaxBytes = src.Limits.PidsMaxTasks, src.Limits.AddressSpaceMaxBytes
	held.SystemMemoryMaxBytes = src.Limits.SystemMemoryMaxBytes
	held.HugePools = slices.Clone(src.Limits.HugePools)
	held.HugePools[0].Pages = 11
	sample(held.limits(), true)
	_, err = guestPagePoolOriginalInputs(k, nil, boot)
	require.Error(t, err, "bootstrap still uses its original budget")
	reject() // 尚无运行期命令，只能确认原启动目标。
	r.Original, r.Held, r.Applied = &held, &held, true
	save()
	writes := k.writes
	high, err := g.ReadGuestPagePoolStage(ctx)
	require.NoError(t, err)
	require.Equal(t, held.HugePools, high.Actual.HugePools)
	require.Equal(t, before.FinalObservedSHA256, high.FinalObservedSHA256)
	require.Equal(t, before.OriginalBootstrapSHA256, high.OriginalBootstrapSHA256)
	require.False(t, high.VMShrinkPermit)

	// 第二次读回保持正常，第一次采样有任何漂移也必须拒绝。
	observed := k.source.current
	for name, change := range map[string]func(*guestPagePoolObservation){
		"one short":           func(o *guestPagePoolObservation) { o.Pools[0].Pages--; o.Pools[0].FreePages-- },
		"at ceiling":          func(o *guestPagePoolObservation) { o.Pools[0].Pages++ },
		"identity":            func(o *guestPagePoolObservation) { o.Identity.CgroupInode++ },
		"missing zero hstate": func(o *guestPagePoolObservation) { o.Pools = o.Pools[:1] },
		"overcommit":          func(o *guestPagePoolObservation) { o.Pools[0].OvercommitPages++ },
	} {
		t.Run(name, func(t *testing.T) {
			drift := observed
			drift.Pools = slices.Clone(observed.Pools)
			change(&drift)
			k.source.current = drift
			defer func() { k.source.current = observed }()
			got, err := g.ReadGuestPagePoolStage(ctx)
			require.ErrorIs(t, err, ErrUnknown)
			require.Zero(t, got)
		})
	}
	k.e.HugeArrayPools.Pools[0].MaxBytes--
	reject()
	k.e.HugeArrayPools.Pools[0].MaxBytes++
	next := held
	next.Revision++
	r.Original, r.Applied = &next, false
	save()
	reject()
	require.Equal(t, writes, k.writes)
	require.Zero(t, k.normalWrites)
	require.Zero(t, k.poolWrites)

	// 两次实测都与 Held 相符，也不能突破冻结上限。
	r.Original, r.Applied = &held, true
	held.HugePools[0].Pages = 13
	sample(held.limits(), true)
	save()
	reject()
	held.HugePools[0].Pages = 11
	sample(held.limits(), true)
	save()
	_, err = g.ReadGuestPagePoolStage(ctx)
	require.NoError(t, err)
	pending := "array-populate." + physicalDigest([]byte("fixture pending")) + ".pending.json"
	require.NoError(t, os.WriteFile(filepath.Join(g.config.StateDir, pending), []byte("{}"), 0600))
	reject()
}
