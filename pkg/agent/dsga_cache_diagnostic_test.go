package agent

import (
	"errors"
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/owner"
	"github.com/neondatabase/autoscaling/pkg/dsga/policy"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
	"go.uber.org/zap"
	"go.uber.org/zap/zaptest/observer"
)

func TestCacheDiagnosticOnlyLogsTransitionsAndNumbers(t *testing.T) {
	core, events := observer.New(zap.InfoLevel)
	log := zap.New(core)
	var state cacheLogState
	d := &owner.CacheDiagnostic{Stage: "demand", Failed: true}
	r := &runtimeselection.Status{State: "applied", AppliedGeneration: 4, DesiredGeneration: 4}
	tick := owner.Tick{RuntimeSelection: r, Cache: d, Err: errors.New("do-not-export")}
	state.observe(log, tick)
	state.observe(log, tick)
	if events.Len() != 2 {
		t.Fatalf("expected one selection and one diagnostic, got %d", events.Len())
	}
	d.Stage = "evaluation"
	d.Failed = false
	d.Evaluation = policy.CacheEvaluation{Reason: "window", TargetBuffers: 1024, RequiredMillis: 30000}
	d.Sample.Current.ID = "do-not-export"
	d.Sample.At = time.Unix(1700000000, 5000)
	// Keep a later, unrelated tick error. The cache decision must stay successful.
	tick.Err = errors.New("unrelated lease error")
	state.observe(log, tick)
	d.Evaluation.WindowMillis = 20000
	state.observe(log, tick)
	state.lastAt = state.lastAt.Add(-2 * time.Minute)
	state.observe(log, tick)
	d.Evaluation.Reason = "selected"
	state.observe(log, tick)
	records := events.FilterMessage("DSGA fixed-cache observation").All()
	if len(records) != 4 {
		t.Fatalf("unexpected events: %d", len(records))
	}
	for _, r := range records {
		if strings.Contains(fmt.Sprint(r.ContextMap()), "do-not-export") {
			t.Fatal("unbounded diagnostic data")
		}
	}
	fields := records[3].ContextMap()
	if records[0].ContextMap()["code"] != "unclassified" || fields["code"] != "" || fields["reason"] != "selected" || fields["sample_unix_us"] != d.Sample.At.UnixMicro() || fields["required_ms"] != int64(30000) {
		t.Fatal("decision inputs not preserved")
	}
}
