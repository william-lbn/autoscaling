//go:build linux

package resourceguard

import (
	"context"
	"encoding/json"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
)

func TestHugeQuotaTransitionArrayGeometry(t *testing.T) {
	const page = 2 << 20
	var source nativeBirthSourceBinding
	source.PolicySHA256 = strings.Repeat("37", 32)
	source.Policy.ArrayProvider = NativeArrayProviderPolicy{
		ProtocolVersion: 1, Kind: "hugetlb", MainSharedProvider: "normal", HugetlbShmGroupGID: 77,
		PageBytes: [4]uint32{page, page, page, page},
	}
	source.Policy.ElementBytes = [4]uint64{64, 8192, 16, 8}
	var m arrayRegistryWireRequest
	for i, n := range source.Policy.ElementBytes {
		m.Ranges[i] = arrayRegistryWireRange{Page: page, Element: n, Mapped: (2048*n + page - 1) &^ (page - 1)}
	}
	for _, grow := range []bool{true, false} {
		f := newPhysicalQuotaFixture(t, grow)
		x := hugeQuotaProgress{transition: &hugeQuotaTransition{Original: f.q.old, PolicySHA256: source.PolicySHA256}}
		v := NormalQuotaEnvelope{ProtocolVersion: 1, Phase: "pre-grow"}
		v.Command.HugePools = f.q.target.HugePools
		v.Command.MemoryMaxBytes = f.q.target.MemoryMaxBytes
		v.Command.OutsideUpperBytes = f.q.target.OutsideUpperBytes
		v.Command.SystemMemoryMaxBytes = f.q.target.SystemMemoryMaxBytes
		v.Command.AddressSpaceMaxBytes = f.q.target.AddressSpaceMaxBytes
		v.Command.PidsMaxTasks = f.q.target.PidsMaxTasks
		v.PGRequest.Kind, v.PGRequest.TargetBuffers = control.Grow, 2048
		if !grow {
			v.ProtocolVersion, v.Phase, v.PGResponse = 2, "online-released-shrink", &control.ControlResponse{}
			v.PGRequest.Kind, v.PGRequest.TargetBuffers = control.Shrink, 256
		}
		require.NoError(t, checkHugeTransitionGeometry(v, source, m, &x))
		bad := m
		bad.Ranges[3].Element++
		require.ErrorIs(t, checkHugeTransitionGeometry(v, source, bad, &x), ErrUnknown)
		bad = m
		bad.Ranges[1].Mapped = page - 1
		require.ErrorIs(t, checkHugeTransitionGeometry(v, source, bad, &x), ErrUnknown)
		changed := v
		changed.Command = cloneCommand(v.Command)
		changed.Command.HugePools[0].Pages++
		require.ErrorIs(t, checkHugeTransitionGeometry(changed, source, m, &x), ErrUnknown)
		changed = v
		changed.Phase = "reserve-peak"
		require.ErrorIs(t, checkHugeTransitionGeometry(changed, source, m, &x), ErrUnknown)
		x.count = 3
		require.ErrorIs(t, checkHugeTransitionGeometry(v, source, m, &x), ErrUnknown)
	}
}

func TestHugeQuotaTransitionShrinkMidpoint(t *testing.T) {
	f := newPhysicalQuotaFixture(t, false)
	require.NoError(t, f.q.move(context.Background(), 0))
	h := f.e.HugeArrayPools.Pools[0]
	const prefix = 4 << 21
	require.ErrorIs(t, checkHugeQuotaReleasedPrefix(h, prefix), ErrUnknown)
	check := func(v HugeArrayHstateEvidence) error {
		return checkHugeShrinkingMidpoint(v, prefix, f.q.old, f.q.target)
	}
	require.NoError(t, check(h))
	for _, drift := range []func(*HugeArrayHstateEvidence){
		func(v *HugeArrayHstateEvidence) { v.PoolPages++ },
		func(v *HugeArrayHstateEvidence) { v.MaxBytes += 2 << 20 },
		func(v *HugeArrayHstateEvidence) { v.ReservedMaxBytes += 2 << 20 },
		func(v *HugeArrayHstateEvidence) { v.CurrentBytes++ },
		func(v *HugeArrayHstateEvidence) { v.ReservedCurrentBytes = prefix + (2 << 20) },
		func(v *HugeArrayHstateEvidence) { v.ReservedPages += 2 },
		func(v *HugeArrayHstateEvidence) { v.Migration.Inflight++; v.Migration.Admitted++ },
	} {
		next := h
		drift(&next)
		require.ErrorIs(t, check(next), ErrUnknown)
	}
	require.NoError(t, f.q.move(context.Background(), 1))
	require.NoError(t, checkHugeQuotaReleasedPrefix(f.e.HugeArrayPools.Pools[0], prefix))
}

func TestHugeQuotaTransitionRetainedIntent(t *testing.T) {
	v := newHugeWALFixture(t, false).auth.original
	ref, err := normalQuotaReference(v)
	require.NoError(t, err)
	e := normalQuotaStoredEnvelope{ProtocolVersion: 2, HugeOriginal: &v, Envelope: normalQuotaProtocolFixture(t, v.Command)}
	raw, err := json.Marshal(e)
	require.NoError(t, err)
	var stored normalQuotaStoredEnvelope
	require.NoError(t, control.UnmarshalObject(raw, &stored))
	require.NoError(t, stored.checkOriginal(v.Command))
	require.Equal(t, v, *stored.HugeOriginal)
	c := v.Command
	c.Revision++
	require.ErrorIs(t, stored.checkOriginal(c), ErrUnknown)
	stored.ProtocolVersion = 1
	require.ErrorIs(t, stored.checkOriginal(v.Command), ErrUnknown)
	// 已有原件与重读的上限相同，动态负载读数可变，不可据其重算原意图。
	current := cloneSplit(v.Original)
	current.Parent.MemoryCurrentBytes++
	require.NoError(t, normalSplitQuotaMatches(v, current, false, false))
	current.Arrays.MemoryMaxBytes += 65536
	require.Error(t, normalSplitQuotaMatches(v, current, false, false))
	proto, err := migrationIdleQuotaProtocol(ref, v, true)
	require.NoError(t, err)
	require.Equal(t, uint32(1), proto)
	_, err = migrationIdleQuotaProtocol(ref, v, false)
	require.ErrorIs(t, err, ErrUnknown)
	ref.ProtocolVersion = 1
	_, err = migrationIdleQuotaProtocol(ref, v, true)
	require.ErrorIs(t, err, ErrUnknown)
}
