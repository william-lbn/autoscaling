package owner

import (
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

func idleTimingFixture() *idleRecoveryAttempt {
	start := time.Unix(1000, 0)
	r := &idleRootRecovery{
		closeSequence: 10, selectedAt: start, nextRead: start.Add(10 * time.Second),
		deadline: start.Add(30 * time.Second), completionDeadline: start.Add(180 * time.Second),
	}
	r.instance.PGBootID = 3
	return &idleRecoveryAttempt{
		lifecycleStage: lifecycleAfterComplete, reopenStage: "send",
		selection: r, intentStarted: start.Add(21 * time.Second), intentConfirmed: start.Add(22 * time.Second),
		verifiedAt: start.Add(55 * time.Second), recordedSequence: 14, readbackAccepted: true,
	}
}

func idleTimingMap(t *testing.T, a *idleRecoveryAttempt) map[string]any {
	t.Helper()
	out := make(map[string]any)
	fields := a.timingFields()
	require.Len(t, fields, 24)
	for i := 0; i < len(fields); i += 2 {
		key := fields[i].(string)
		require.NotContains(t, out, key)
		out[key] = fields[i+1]
	}
	return out
}

func TestIdleTimingOriginalClock(t *testing.T) {
	a := idleTimingFixture()
	a.selection.nextRead = a.selection.nextRead.Add(10 * time.Second)
	before := *a.selection
	require.Equal(t, map[string]any{
		"stage": "after_complete", "source_stage": "send",
		"pg_boot_id": before.instance.PGBootID, "close_sequence": before.closeSequence,
		"recorded_sequence": a.recordedSequence, "intent_window_ns": int64(30e9), "total_window_ns": int64(180e9),
		"intent_start_ns": int64(21e9), "intent_ack_ns": int64(22e9), "verified_readback_ns": int64(55e9),
		"intent_timing": "confirmed_in_window", "completion_timing": "verified_in_window",
	}, idleTimingMap(t, a))
	require.Equal(t, before, *a.selection)
}

func TestIdleTimingSeparateWindows(t *testing.T) {
	a := idleTimingFixture()
	a.intentConfirmed = a.selection.deadline
	m := idleTimingMap(t, a)
	require.Equal(t, "unconfirmed", m["intent_timing"])
	require.Equal(t, "verified_in_window", m["completion_timing"])
	a.intentStarted = a.selection.deadline
	require.Equal(t, "started_outside_window", idleTimingMap(t, a)["intent_timing"])
	a = idleTimingFixture()
	a.intentConfirmed = a.selection.deadline.Add(-time.Nanosecond)
	a.verifiedAt = a.selection.completionDeadline
	a.readbackAccepted = false
	m = idleTimingMap(t, a)
	require.Equal(t, "confirmed_in_window", m["intent_timing"])
	require.Equal(t, "readback_outside_window", m["completion_timing"])
	a.verifiedAt = a.verifiedAt.Add(-time.Nanosecond)
	require.Equal(t, "unconfirmed", idleTimingMap(t, a)["completion_timing"])
	a.readbackAccepted = true
	require.Equal(t, "verified_in_window", idleTimingMap(t, a)["completion_timing"])
}

func TestIdleTimingMissingProof(t *testing.T) {
	a := idleTimingFixture()
	a.intentConfirmed = time.Time{}
	a.verifiedAt = time.Time{}
	a.recordedSequence = 0
	a.readbackAccepted = false
	m := idleTimingMap(t, a)
	require.Equal(t, int64(-1), m["intent_ack_ns"])
	require.Equal(t, int64(-1), m["verified_readback_ns"])
	require.Equal(t, "unconfirmed", m["intent_timing"])
	require.Equal(t, "unconfirmed", m["completion_timing"])
	for _, mutate := range []func(*idleRecoveryAttempt){
		func(a *idleRecoveryAttempt) { a.selection.selectedAt = time.Time{} },
		func(a *idleRecoveryAttempt) { a.intentStarted = time.Time{} },
		func(a *idleRecoveryAttempt) { a.intentConfirmed = a.intentStarted.Add(-time.Nanosecond) },
		func(a *idleRecoveryAttempt) { a.selection.closeSequence = 0 },
	} {
		a := idleTimingFixture()
		mutate(a)
		m := idleTimingMap(t, a)
		require.Equal(t, "unconfirmed", m["intent_timing"])
		require.Equal(t, "unconfirmed", m["completion_timing"])
	}
	a = idleTimingFixture()
	a.recordedSequence = a.selection.closeSequence
	require.Equal(t, "unconfirmed", idleTimingMap(t, a)["completion_timing"])
}

func TestIdleRootLogIdentity(t *testing.T) {
	f := idleRootFacts{vmUID: "original", ownerEpoch: 4, pgBootID: 7}
	require.Equal(t, []any{"vm_uid", "original", "owner_epoch", f.ownerEpoch, "pg_boot_id", f.pgBootID}, f.logIdentity())
	for _, partial := range []idleRootFacts{
		{ownerEpoch: 4, pgBootID: 7},
		{vmUID: "original", pgBootID: 7},
		{vmUID: "original", ownerEpoch: 4},
	} {
		require.Empty(t, partial.logIdentity())
	}
}

func TestIdleTimingStageBeforeIntent(t *testing.T) {
	a := idleTimingFixture()
	a.lifecycleStage = lifecycleReopen
	a.reopenStage = "source_audit"
	a.intentStarted, a.intentConfirmed, a.verifiedAt = time.Time{}, time.Time{}, time.Time{}
	a.recordedSequence = 0
	a.readbackAccepted = false
	m := idleTimingMap(t, a)
	require.Equal(t, "reopen", m["stage"])
	require.Equal(t, "source_audit", m["source_stage"])
	require.Equal(t, "unconfirmed", m["intent_timing"])
	require.Equal(t, "unconfirmed", m["completion_timing"])
	require.Equal(t, int64(-1), m["intent_start_ns"])
	a.reopenStage = "arbitrary external text"
	require.Equal(t, "unclassified", idleTimingMap(t, a)["source_stage"])
}
