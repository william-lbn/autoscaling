package owner

import (
	"testing"
	"time"

	"github.com/go-logr/logr"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
	"github.com/stretchr/testify/require"
	"k8s.io/klog/v2"
)

// 使用同包的串行日志接收器。既不接入真实选主，也不为测试延长本地时钟。
func TestIdleRecoverySelectionStop(t *testing.T) {
	for _, reason := range []string{"first_window_elapsed", "owner_changed", "policy_unavailable", "policy_changed", "not_due"} {
		t.Run(reason, func(t *testing.T) {
			defer klog.CaptureState().Restore()
			sink := new(sourceAuditLogSink)
			klog.SetLogger(logr.New(sink))
			w := &PGWorker{session: &Session{}, automatic: &automaticMemory{}}
			w.automatic.config.SampleIntervalSeconds = 10
			w.automatic.config.MaximumSampleGapSeconds = 30
			w.automatic.config.RequestDeadlineSeconds = 120
			policy, ok := w.currentIdleRecoveryPolicy()
			require.True(t, ok)
			start := time.Now()
			if reason == "first_window_elapsed" {
				start = start.Add(-31 * time.Second)
			}
			r := &idleRootRecovery{policy: policy, selector: "private-selector", closeSequence: 35,
				selectedAt: start, nextRead: start.Add(policy.interval), deadline: start.Add(policy.gap),
				completionDeadline: start.Add(policy.request)}
			r.instance.PGBootID = 7
			r.instance.VMUID = "private-vm"
			r.instance.ComputeInstanceID = "private-compute"
			r.owner.Epoch = 4
			r.owner.HolderID = "private-holder"
			w.session.actor = r.owner
			w.idleRootRecovery = r
			switch reason {
			case "first_window_elapsed", "owner_changed":
				// 同时过期和换主时保留原判定顺序。
				w.session.actor.Epoch++
			case "policy_unavailable":
				w.automatic = nil
			case "policy_changed":
				w.automatic.config.MaximumSampleGapSeconds++
			}
			before := *r
			for i := 0; i < 2; i++ {
				handled, progress, err := w.advanceIdleRootRecovery(t.Context())
				require.NoError(t, err)
				require.False(t, handled)
				require.Equal(t, pgexec.AwaitingFact, progress)
			}
			require.Equal(t, before, *r)
			rows := sink.read()
			if reason == "not_due" {
				require.Same(t, r, w.idleRootRecovery)
				require.Empty(t, rows)
				return
			}
			require.Nil(t, w.idleRootRecovery)
			require.Len(t, rows, 1)
			require.Equal(t, "DSGA idle Root recovery selection stopped", rows[0].message)
			fields := rows[0].values
			require.Len(t, fields, 30)
			require.Equal(t, []any{"reason", reason, "owner_epoch", r.owner.Epoch, "selection_elapsed_ns"}, fields[:5])
			elapsed := fields[5].(int64)
			require.GreaterOrEqual(t, elapsed, int64(0))
			if reason == "first_window_elapsed" {
				require.GreaterOrEqual(t, elapsed, int64(30e9))
			}
			// 原意图和完成时间均未知。逐字段检查，禁止输出其他标识、策略或选择正文。
			require.Equal(t, []any{"stage", "before_recovery", "source_stage", "selection",
				"pg_boot_id", r.instance.PGBootID, "close_sequence", r.closeSequence, "recorded_sequence", control.Uint64(0),
				"intent_window_ns", int64(30e9), "total_window_ns", int64(120e9),
				"intent_start_ns", int64(-1), "intent_ack_ns", int64(-1), "verified_readback_ns", int64(-1),
				"intent_timing", "unconfirmed", "completion_timing", "unconfirmed"}, fields[6:])
		})
	}
}

func TestIdleRecoverySelectionStopReasonFilter(t *testing.T) {
	defer klog.CaptureState().Restore()
	sink := new(sourceAuditLogSink)
	klog.SetLogger(logr.New(sink))
	r := idleTimingFixture().selection
	for _, reason := range []string{"close_ack_outside_window", "snapshot_not_dispatchable",
		"original_close_not_confirmed", "resource_owner_missing", "pending_command", "suspension_selected", "unclassified"} {
		raw := reason
		if reason == "unclassified" {
			raw = "private-untrusted-text"
		}
		r.logSelectionStop(raw, r.deadline)
		rows := sink.read()
		values := rows[len(rows)-1].values
		require.Equal(t, reason, values[1])
		require.Equal(t, int64(30e9), values[5])
		require.NotContains(t, values, "private-untrusted-text")
	}
}
