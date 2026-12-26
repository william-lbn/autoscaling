package vmguard

import (
	"context"
	"errors"
	"github.com/neondatabase/autoscaling/pkg/api/runnerdiagnostic"
	"testing"
	"time"
)

func TestInitialDriveTraceBoundary(t *testing.T) {
	now := time.Now()
	trace := initialDriveTrace{start: now.Add(-180 * time.Second), entered: now.Add(-5321 * time.Millisecond), phase: "guestPrepare"}
	private := errors.New("private cause")
	if trace.finish(nil, context.Canceled, now) != nil {
		t.Fatal("success changed")
	}
	for _, tc := range []struct {
		cause, ctx error
		code       string
	}{
		{private, nil, "failed"}, {private, context.DeadlineExceeded, "failedAfterDeadline"},
		{private, context.Canceled, "failedAfterCancel"}, {errors.Join(private, context.DeadlineExceeded), nil, "deadlineExceeded"},
		{errors.Join(private, context.Canceled), context.Canceled, "canceled"},
	} {
		got := trace.finish(tc.cause, tc.ctx, now)
		if !errors.Is(got, private) || got.Error() != "initialDrive phase=guestPrepare code="+tc.code+" elapsed_ms=180000 phase_ms=5321" {
			t.Fatal(got)
		}
		report := func(e error) runnerdiagnostic.Report {
			return runnerdiagnostic.FromError(runnerdiagnostic.At(runnerdiagnostic.StageQEMURun, errors.Join(errors.New("child exited"), e)))
		}
		if report(got) != report(tc.cause) {
			t.Fatal("changed termination protocol")
		}
	}
}
