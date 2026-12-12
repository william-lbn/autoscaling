//go:build linux

package vmguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"strings"
	"testing"
)

func TestGuestHostFailureLabels(t *testing.T) {
	for _, tc := range []struct {
		cause  error
		reason string
	}{
		{context.DeadlineExceeded, "timeout"}, {context.Canceled, "canceled"},
		{os.ErrPermission, "permission"}, {os.ErrNotExist, "missing"}, {ErrUnknown, "unconfirmed"},
	} {
		cause := fmt.Errorf("private authority detail: %w", tc.cause)
		failure := &guestHostFailure{"start_recheck", cause}
		stage, reason := GuestHostFailureLabels(fmt.Errorf("private: %w", failure))
		if stage != "start_recheck" || reason != tc.reason || !errors.Is(failure, tc.cause) || strings.Contains(failure.Error(), "private") {
			t.Fatalf("incorrect label %q %q", stage, reason)
		}
	}
	stage, reason := GuestHostFailureLabels(errors.New("private"))
	if stage != "unknown" || reason != "unconfirmed" {
		t.Fatal("untyped failure leaked")
	}
	var r *Runner
	got, err := r.ObserveGuestHugeHost(context.Background(), "invalid")
	stage, _ = GuestHostFailureLabels(err)
	if got != nil || !errors.Is(err, ErrUnknown) || stage != "request" {
		t.Fatal("request must fail closed")
	}
}
