//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/stretchr/testify/require"
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"
)

// U模型只替换实际kernel/ISO；生产locked actor和真实临时flock/fsync均复用。
type guestPoolActorKernel struct {
	*bootstrapPreSystemFixtureKernel
	source                   *guestPagePoolBootstrapSource
	mode                     string
	normalWrites, poolWrites int
	t                        *testing.T
}

func (k *guestPoolActorKernel) guestPagePoolBootstrapInputs(*lockedState, BootstrapCommand) (*guestPagePoolBootstrapSource, error) {
	return k.source, nil
}
func (k *guestPoolActorKernel) guestPagePoolBootstrapOriginal(s *lockedState, c BootstrapCommand) (*guestPagePoolBootstrapSource, error) {
	return k.source, nil
}
func (k *guestPoolActorKernel) originalDisk(c Limits, normal bool) error {
	raw, e := os.ReadFile(filepath.Join(k.stateDir, "state.json"))
	if e != nil {
		return e
	}
	var r record
	if e = json.Unmarshal(raw, &r); e != nil {
		return e
	}
	if r.Bootstrap == nil || r.Bootstrap.Applied || r.Bootstrap.GuestPagePool == nil || !reflect.DeepEqual(c, r.Bootstrap.Original.Limits) || normal != (r.Bootstrap.GuestPagePool.NormalObserved == nil) {
		return fmt.Errorf("effect preceded full original/phase fsync")
	}
	return nil
}
func (k *guestPoolActorKernel) guestPagePoolApplyNormal(c Limits) error {
	if e := k.originalDisk(c, true); e != nil {
		return e
	}
	k.normalWrites++
	actual := c
	actual.HugePools = append([]HugePool(nil), c.HugePools...)
	for i := range actual.HugePools {
		actual.HugePools[i].Pages = 0
	}
	if e := k.applyFixture(actual); e != nil {
		return e
	}
	if k.mode == "normal-lost-reply" {
		return errors.New("U original normal reply lost")
	}
	return nil
}
func (k *guestPoolActorKernel) guestPagePoolApplyFinal(c Limits, source nativeBirthSourceBinding) error {
	if e := k.originalDisk(c, false); e != nil {
		return e
	}
	k.poolWrites++
	actual := c
	actual.HugePools = append([]HugePool(nil), c.HugePools...)
	if k.mode == "pool-partial" {
		actual.HugePools[0].Pages = 1
	}
	if e := k.applyFixture(actual); e != nil {
		return e
	}
	k.completeActual(c, actual.HugePools)
	if k.mode == "pool-partial" || k.mode == "pool-lost-reply" {
		return errors.New("U original pool effect reply lost")
	}
	return nil
}
func (k *guestPoolActorKernel) completeActual(l Limits, pools []HugePool) {
	k.e.HugeArrayPools = &HugeArrayPoolsEvidence{ProtocolVersion: 1, PolicySHA256: k.source.native.PolicySHA256, CgroupDevice: k.id.CgroupDevice, CgroupInode: k.id.CgroupInode, PostgresGID: 70}
	k.snapshot.GuestPagePool = &guestPagePoolObservation{ProtocolVersion: 1, Scope: "original-guest-page-pool-facts-v1", Identity: k.id, NormalMemoryExcludesHugeTLB: true}
	for i, p := range pools {
		cap := l.HugePools[i].PageSizeKB * 1024 * l.HugePools[i].Pages
		k.e.HugeArrayPools.Pools = append(k.e.HugeArrayPools.Pools, HugeArrayHstateEvidence{PageSizeKB: p.PageSizeKB, MaxBytes: cap, ReservedMaxBytes: cap, PoolPages: p.Pages, FreePages: p.Pages})
		k.snapshot.GuestPagePool.Pools = append(k.snapshot.GuestPagePool.Pools, guestPagePoolHstateObservation{PageSizeKB: p.PageSizeKB, Pages: p.Pages, FreePages: p.Pages})
	}
}
func (k *guestPoolActorKernel) guestPagePoolReadFinal(id Identity, l Limits, source nativeBirthSourceBinding) error {
	if k.e.HugeArrayPools == nil {
		return ErrUnknown
	}
	return k.e.HugeArrayPools.validateFor(id, l)
}
func newGuestPoolActorFixture(t *testing.T) (*preSystemFixture, *guestPoolActorKernel, BootstrapCommand) {
	f := newPreSystemFixtureProfile(t, NormalSplitV1PhysicalKernelProfileID)
	in := f.in
	in.source.Limits.HugePools = append([]HugePool(nil), in.source.Limits.HugePools...)
	in.source.Limits.HugePools[0].Pages = 16
	in.sourceRaw, _ = json.Marshal(in.source)
	in.origin.ResourceSourceSHA256 = physicalDigest(in.sourceRaw)
	in.origin.ExpectedBootstrap.Limits = in.source.Limits
	in.guestPagePool = guestPagePoolEffectivePolicy{GuestPagePoolStagePolicy: GuestPagePoolStagePolicy{1, GuestPagePoolStageScope, "hugetlb", "zero", "original-source-limits", "root-bootstrap-before-pg", true}, RuntimeDocumentSHA256: in.origin.RuntimeDocumentSHA256, ResourceSourceSHA256: in.origin.ResourceSourceSHA256}
	digest, e := in.guestPagePool.sha()
	require.NoError(t, e)
	in.policy.GuestPagePoolProtocolVersion = 1
	in.policy.GuestPagePoolPolicySHA256 = digest
	in.origin.Policy.GuestPagePoolProtocolVersion = 1
	in.origin.Policy.GuestPagePoolPolicySHA256 = digest
	in.policyRaw, _ = json.Marshal(in.policy)
	in.policySHA = physicalDigest(in.policyRaw)
	in.originSHA, e = in.origin.ReferenceSHA256()
	require.NoError(t, e)
	zero := guestPagePoolObservation{1, "original-guest-page-pool-facts-v1", in.origin.First.Identity, true, nil}
	for _, p := range in.source.Limits.HugePools {
		zero.Pools = append(zero.Pools, guestPagePoolHstateObservation{PageSizeKB: p.PageSizeKB})
	}
	f.k.snapshot.GuestPagePool = &zero
	f.in = in
	require.NoError(t, f.in.validate(f.g.config))
	raw, _ := json.Marshal(in.origin)
	require.NoError(t, os.WriteFile(filepath.Join(f.directory, physicalOriginDataName), raw, 0600))
	confirmation, _ := json.Marshal(physicalOriginConfirmation{1, physicalDigest(raw)})
	require.NoError(t, os.WriteFile(filepath.Join(f.directory, physicalOriginConfirmName), confirmation, 0600))
	_, e = f.run(context.Background(), preSystemPrepare)
	require.NoError(t, e)
	k := &guestPoolActorKernel{bootstrapPreSystemFixtureKernel: &bootstrapPreSystemFixtureKernel{preSystemFixtureKernel: f.k, in: in}, t: t}
	k.source = &guestPagePoolBootstrapSource{source: in.source, plan: RuntimeBootRequirements{guestPagePool: in.guestPagePool}, earlySHA: strings.Repeat("ab", 32), current: zero, native: nativeBirthSourceBinding{PolicySHA256: strings.Repeat("cd", 32)}}
	k.e.GuestMemTotalBytes = 1 << 30
	k.e.TaskLimit = &TaskLimitEvidence{MaxTasks: in.source.Limits.PidsMaxTasks}
	k.e.AddressSpace = &AddressSpaceEvidence{Irreversible: true}
	k.e.HugePools = append([]HugePool(nil), in.source.Limits.HugePools...)
	for i := range k.e.HugePools {
		k.e.HugePools[i].Pages = 0
	}
	k.e.HugeOvercommitDisabled = true
	k.e.WholePoolUpperBytes = 0
	f.g.kernel = k
	return f, k, in.origin.ExpectedBootstrap
}
func TestGuestPagePoolActorSingleFullIntentNormalBeforePool(t *testing.T) {
	f, k, c := newGuestPoolActorFixture(t)
	actual, e := runBootstrapPreSystem(t, f, c, false, false)
	require.NoError(t, e)
	require.EqualValues(t, 16, actual.HugePools[0].Pages)
	require.Equal(t, 1, k.normalWrites)
	require.Equal(t, 1, k.poolWrites)
	r := readBootstrapPreSystemRecord(t, f)
	require.True(t, r.Bootstrap.Applied)
	require.Equal(t, c, r.Bootstrap.Original)
	require.NoError(t, r.validate(c.Identity))
	require.NotNil(t, r.Bootstrap.GuestPagePool.NormalObserved)
	require.Zero(t, r.Bootstrap.GuestPagePool.NormalObserved.HugePools[0].Pages)
	require.NotNil(t, r.Bootstrap.GuestPagePool.FinalObserved)
	for _, op := range []struct{ o, r bool }{{false, false}, {true, false}, {false, true}} {
		_, e = runBootstrapPreSystem(t, f, c, op.o, op.r)
		require.NoError(t, e)
	}
	require.Equal(t, 1, k.normalWrites)
	require.Equal(t, 1, k.poolWrites)
}
func TestGuestPagePoolActorUnknownNeverReplaysSetter(t *testing.T) {
	for _, mode := range []string{"normal-lost-reply", "pool-partial", "pool-lost-reply"} {
		t.Run(mode, func(t *testing.T) {
			f, k, c := newGuestPoolActorFixture(t)
			k.mode = mode
			_, e := runBootstrapPreSystem(t, f, c, false, false)
			require.ErrorIs(t, e, ErrUnknown)
			normal, pool := k.normalWrites, k.poolWrites
			r := readBootstrapPreSystemRecord(t, f)
			require.False(t, r.Bootstrap.Applied)
			require.Equal(t, c, r.Bootstrap.Original)
			for _, op := range []struct{ o, r bool }{{false, false}, {true, false}, {false, true}} {
				_, e = runBootstrapPreSystem(t, f, c, op.o, op.r)
				if mode == "pool-lost-reply" && op.r {
					require.NoError(t, e)
				} else {
					require.ErrorIs(t, e, ErrUnknown)
				}
			}
			require.Equal(t, normal, k.normalWrites)
			require.Equal(t, pool, k.poolWrites)
			if mode == "pool-lost-reply" {
				require.True(t, readBootstrapPreSystemRecord(t, f).Bootstrap.Applied)
			} else {
				require.False(t, readBootstrapPreSystemRecord(t, f).Bootstrap.Applied)
			}
		})
	}
}
