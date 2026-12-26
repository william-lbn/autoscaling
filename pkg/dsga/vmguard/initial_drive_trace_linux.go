package vmguard

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// Only static phase names from drive are recorded. Keep the termination
// protocol unchanged and the original cause available to errors.Is/As.
type initialDriveTrace struct {
	start, entered time.Time
	phase          string
}

func (t *initialDriveTrace) enter(phase string) {
	t.phase, t.entered = phase, time.Now()
}

type initialDriveFailure struct {
	phase, code           string
	elapsed, phaseElapsed time.Duration
	cause                 error
}

func (e *initialDriveFailure) Error() string {
	return fmt.Sprintf("initialDrive phase=%s code=%s elapsed_ms=%d phase_ms=%d", e.phase, e.code, e.elapsed.Milliseconds(), e.phaseElapsed.Milliseconds())
}
func (e *initialDriveFailure) Unwrap() error { return e.cause }
func (t initialDriveTrace) finish(err, ctxErr error, now time.Time) error {
	if err == nil {
		return nil
	}
	code := "failed"
	switch {
	case errors.Is(err, context.DeadlineExceeded):
		code = "deadlineExceeded"
	case errors.Is(err, context.Canceled):
		code = "canceled"
	case ctxErr == context.DeadlineExceeded:
		code = "failedAfterDeadline"
	case ctxErr == context.Canceled:
		code = "failedAfterCancel"
	}
	return &initialDriveFailure{phase: t.phase, code: code, elapsed: now.Sub(t.start), phaseElapsed: now.Sub(t.entered), cause: err}
}
