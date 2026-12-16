package owner

import "time"

// The Owner's monotonic clock bounds each observation relative to the
// original selection, including any read-only retries. Neither a later
// journal snapshot nor the timestamp of this log can recreate these bounds.
func (a *idleRecoveryAttempt) timingFields() []any {
	r := a.selection
	elapsed := func(t time.Time) int64 {
		if r.selectedAt.IsZero() || t.IsZero() || t.Before(r.selectedAt) {
			return -1
		}
		return t.Sub(r.selectedAt).Nanoseconds()
	}
	first, total := elapsed(r.deadline), elapsed(r.completionDeadline)
	start, ack, read := elapsed(a.intentStarted), elapsed(a.intentConfirmed), elapsed(a.verifiedAt)
	intent, completion := "unconfirmed", "unconfirmed"
	valid := first > 0 && total >= first && r.closeSequence != 0 && start >= 0
	if valid && start >= first {
		intent = "started_outside_window"
	} else if valid && ack >= start && ack < first {
		// A successful CAS reply gives an upper bound on persistence.
		// A late or lost reply cannot tell us when the write took effect.
		intent = "confirmed_in_window"
	}
	// Report completion independently. A timely readback cannot rescue an
	// unconfirmed first window, nor can either observation certify SQL uptime.
	if valid && ack >= start && read >= ack && a.recordedSequence > r.closeSequence {
		if read >= total {
			completion = "readback_outside_window"
		} else if a.readbackAccepted {
			completion = "verified_in_window"
		}
	}
	return []any{
		// The outer stage identifies completion failures after a successful
		// reopen. The inner stage describes only the latest reopen check.
		"stage", string(a.lifecycleStage), "source_stage", serviceReopenDiagnosticStage(a.reopenStage),
		"pg_boot_id", r.instance.PGBootID, "close_sequence", r.closeSequence,
		"recorded_sequence", a.recordedSequence, "intent_window_ns", first, "total_window_ns", total,
		"intent_start_ns", start, "intent_ack_ns", ack, "verified_readback_ns", read,
		"intent_timing", intent, "completion_timing", completion,
	}
}
