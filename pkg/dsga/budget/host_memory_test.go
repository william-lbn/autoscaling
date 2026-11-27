package budget

import (
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/stretchr/testify/require"
	"math"
	"testing"
)

func hostMemoryFixture(t *testing.T) (Prepared, HostReservation) {
	p, _ := settlementPrepared(t)
	h := HostReservation{ProtocolVersion: 3, Request: p.Request, Identity: p.Identity, Incarnation: "1234567890abcdef1234567890abcdef",
		SourceID: "original-host", RunnerPodName: p.RunnerPodName, RunnerPodUID: "runner-one", NodeName: "node", NodeUID: "node-one",
		HostOverheadBytes: 4 << 20, HoldUntilExplicitSettlement: true, HostMemoryAccountingVersion: 1,
		HostNormalReservedMemoryBytes: 256 << 20, HostHugePageSizeBytes: 2 << 20, HostHugeReservedMemoryBytes: 4 << 30,
		ReservedMemoryBytes: (4 << 30) + (256 << 20)}
	return p, h
}

func TestHostMemoryReservationSeparatesGuestTargetAndPhysicalAxes(t *testing.T) {
	p, h := hostMemoryFixture(t)
	require.NoError(t, h.ValidateFor(p, h.Incarnation))
	require.Greater(t, uint64(h.ReservedMemoryBytes), uint64(p.Request.TargetVMMemoryBytes))
	vector, err := h.MemoryVector()
	require.NoError(t, err)
	require.EqualValues(t, 256<<20, vector.NormalBytes)
	require.EqualValues(t, 4<<30, vector.HugeBytes)
	before := p.Request
	raw, err := json.Marshal(h)
	require.NoError(t, err)
	var decoded HostReservation
	require.NoError(t, json.Unmarshal(raw, &decoded))
	require.Equal(t, h, decoded, "Host reservation remains comparable with scalar extensions")
	require.Equal(t, before, p.Request, "Host physical totals must not rewrite Guest request")
	for _, mode := range []string{"version", "axis-version", "total", "no-normal", "normal-under-overhead", "page-size", "no-huge", "unaligned", "overflow", "before-outside-max", "guest-only-total"} {
		t.Run(mode, func(t *testing.T) {
			original, bad := p, h
			switch mode {
			case "version":
				bad.ProtocolVersion = 2
			case "axis-version":
				bad.HostMemoryAccountingVersion = 2
			case "total":
				bad.ReservedMemoryBytes++
			case "no-normal":
				bad.HostNormalReservedMemoryBytes = 0
			case "normal-under-overhead":
				bad.HostNormalReservedMemoryBytes = 1
				bad.ReservedMemoryBytes = bad.HostHugeReservedMemoryBytes + 1
			case "page-size":
				bad.HostHugePageSizeBytes = 3 << 20
			case "no-huge":
				bad.HostHugeReservedMemoryBytes = 0
			case "unaligned":
				bad.HostHugeReservedMemoryBytes++
				bad.ReservedMemoryBytes++
			case "overflow":
				bad.HostHugeReservedMemoryBytes = math.MaxUint64
			case "before-outside-max":
				original.VMBeforeMemoryBytes = 8 << 30
			case "guest-only-total":
				bad.ReservedMemoryBytes = original.Request.TargetVMMemoryBytes
			}
			require.Error(t, bad.ValidateFor(original, bad.Incarnation))
		})
	}
}

func TestHostMemoryReservationWireDoesNotUpgradeHistoricalClaims(t *testing.T) {
	p, current := hostMemoryFixture(t)
	for _, version := range []uint32{1, 2} {
		h := current
		h.ProtocolVersion = version
		h.HostMemoryAccountingVersion = 0
		h.HostNormalReservedMemoryBytes = 0
		h.HostHugePageSizeBytes = 0
		h.HostHugeReservedMemoryBytes = 0
		h.ReservedMemoryBytes = p.Request.TargetVMMemoryBytes + h.HostOverheadBytes
		require.NoError(t, h.ValidateFor(p, h.Incarnation))
		raw, err := json.Marshal(h)
		require.NoError(t, err)
		for _, key := range hostMemoryWireFields {
			require.NotContains(t, string(raw), key, "legacy serialized fields and SHA inputs stay unchanged")
		}
		var round HostReservation
		require.NoError(t, json.Unmarshal(raw, &round))
		require.Equal(t, h, round)
		injected := append([]byte(`{"host_memory_accounting_version":0,`), raw[1:]...)
		require.Error(t, json.Unmarshal(injected, &round), "old wire cannot quietly acquire even zero-valued new-axis fields")
	}
	raw, err := json.Marshal(current)
	require.NoError(t, err)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &fields))
	for _, key := range hostMemoryWireFields {
		copy := map[string]json.RawMessage{}
		for k, v := range fields {
			copy[k] = v
		}
		delete(copy, key)
		incomplete, err := json.Marshal(copy)
		require.NoError(t, err)
		var round HostReservation
		require.Error(t, json.Unmarshal(incomplete, &round), key)
	}
	_, err = (HostMemoryVector{NormalBytes: control.Uint64(math.MaxInt64), HugePageSizeBytes: 2 << 20, HugeBytes: 2 << 20}).TotalBytes()
	require.Error(t, err)
}
