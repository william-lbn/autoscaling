package vmguard

import (
	"context"
	"errors"
	"net"
	"os"
)

// Only labels fixed by the observer may reach the Runner log. In particular,
// QMP responses and authority errors can contain private values.
type guestHostFailure struct {
	stage string
	cause error
}

func (e *guestHostFailure) Error() string {
	return "original Guest Host observation failed at " + e.stage
}
func (e *guestHostFailure) Unwrap() error { return e.cause }

func GuestHostFailureLabels(err error) (stage, reason string) {
	stage = "unknown"
	var failure *guestHostFailure
	if errors.As(err, &failure) && failure != nil {
		stage = failure.stage
	}
	var netErr net.Error
	switch {
	case errors.Is(err, context.DeadlineExceeded), errors.As(err, &netErr) && netErr.Timeout():
		return stage, "timeout"
	case errors.Is(err, context.Canceled):
		return stage, "canceled"
	case errors.Is(err, os.ErrPermission):
		return stage, "permission"
	case errors.Is(err, os.ErrNotExist):
		return stage, "missing"
	default:
		return stage, "unconfirmed"
	}
}
