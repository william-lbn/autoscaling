package owner

import (
	"errors"
	"testing"
	"time"

	"github.com/go-logr/logr"
	"k8s.io/klog/v2"
)

func TestServiceReopenRuntimeSelectionExactStages(t *testing.T) {
	// 派发前的运行时选择核验与原闭合选择是不同阶段，不能混记。
	for _, stage := range []string{
		"load", "selection", "finalization", "stable_model", "source_audit",
		"native_observe", "runtime_selection", "snapshot_check", "store_start",
		"send", "audit_source", "audit_renew", "actual_pg_reconcile",
		"actual_budget", "actual_qualification",
	} {
		if serviceReopenDiagnosticStage(stage) != stage {
			t.Fatalf("fixed stage lost: %s", stage)
		}
	}
	for _, input := range []string{
		"", "runtime", "runtime_select", "Runtime_Selection", "runtime-selection",
		" runtime_selection", "runtime_selection ", "runtime_selection\n",
		"runtime_selection\x00", "runtime_selection:private-marker", "private-marker/runtime_selection",
	} {
		if serviceReopenDiagnosticStage(input) != "unclassified" {
			t.Fatal("unexpected stage escaped the fixed set")
		}
	}
}

// 复用已有并发安全的记录器，但不允许通过 Error 通道绕过字段白名单。
type reopenStageLogSink struct{ sourceAuditLogSink }

func (s *reopenStageLogSink) Error(error, string, ...any) {
	s.Info(0, "unexpected error channel")
}

func TestServiceReopenRuntimeSelectionDiagnosticFields(t *testing.T) {
	// klog 是进程级状态。本测试串行替换，并在任何退出路径恢复原配置。
	defer klog.CaptureState().Restore()
	sink := new(reopenStageLogSink)
	klog.SetLogger(logr.New(sink))
	cases := []struct {
		input, stage string
		err          error
		result, kind string
		leaf         string
	}{
		{"runtime_selection", "runtime_selection", ErrServiceSafety, "stopped", "*errors.errorString", "validation_unclassified"},
		{"runtime_selection", "runtime_selection", errors.New("private-body-marker"), "stopped", "*errors.errorString", "validation_unclassified"},
		{"runtime_selection:private-marker", "unclassified", &privateReopenError{}, "stopped", "*owner.privateReopenError", "validation_unclassified"},
		{"runtime_selection", "runtime_selection", nil, "confirmed", "<nil>", "none"},
	}
	for i, tc := range cases {
		if recordServiceReopenCheck(tc.input, time.Now(), tc.err) != tc.err {
			t.Fatalf("case %d: original error changed", i)
		}
		rows := sink.read()
		if len(rows) != i+1 || rows[i].message != "DSGA service reopen check" || len(rows[i].values) != 10 {
			t.Fatalf("case %d: unexpected log shape", i)
		}
		want := map[string]string{
			"stage": tc.stage, "result": tc.result, "error_type": tc.kind, "error_leaf": tc.leaf,
		}
		elapsed := false
		values := rows[i].values
		for j := 0; j < len(values); j += 2 {
			key, ok := values[j].(string)
			if !ok {
				t.Fatalf("case %d: non-string field key", i)
			}
			if key == "elapsed_ms" {
				ms, ok := values[j+1].(int64)
				if !ok || elapsed || ms < 0 {
					t.Fatalf("case %d: unexpected elapsed field", i)
				}
				elapsed = true
				continue
			}
			value, ok := values[j+1].(string)
			expected, known := want[key]
			if !ok || !known || value != expected {
				t.Fatalf("case %d: non-public or duplicate diagnostic field", i)
			}
			delete(want, key)
		}
		if !elapsed || len(want) != 0 {
			t.Fatalf("case %d: missing diagnostic field", i)
		}
	}
}
