package owner

import (
	"context"
	"errors"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func TestRetainedRootGrantWindow(t *testing.T) {
	t.Parallel()
	start := time.Now()
	checked, reads := 0, 0
	view, err := inspectRetainedRoot(t.Context(), func(context.Context) error { checked++; return nil }, func(context.Context) (resourceguard.View, error) {
		reads++
		if reads < 5 {
			return resourceguard.View{}, &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: 401}
		}
		return resourceguard.View{ProtocolVersion: 1}, nil
	})
	if elapsed := time.Since(start); err != nil || view.ProtocolVersion != 1 || reads != 5 || reads != checked || elapsed < 8*time.Second {
		t.Fatalf("view=%v err=%v reads=%d checks=%d time=%v", view.ProtocolVersion, err, reads, checked, elapsed)
	}
}

func TestRetainedRootRejections(t *testing.T) {
	for _, status := range []int{0, 200, 403, 409, 500} {
		calls := 0
		failure := &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: status}
		_, err := inspectRetainedRoot(t.Context(), func(context.Context) error { return nil }, func(context.Context) (resourceguard.View, error) { calls++; return resourceguard.View{}, failure })
		if err != failure || calls != 1 {
			t.Fatalf("retried response %d: %v (%d)", status, err, calls)
		}
	}
}

func TestRetainedRootOwnerLost(t *testing.T) {
	t.Parallel()
	stale := errors.New("original lease changed")
	reads := 0
	_, err := inspectRetainedRoot(t.Context(), func(context.Context) error {
		if reads > 0 {
			return stale
		}
		return nil
	}, func(context.Context) (resourceguard.View, error) {
		reads++
		return resourceguard.View{}, &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: 401}
	})
	if err != stale || reads != 1 {
		t.Fatal("sent another read after owner changed", err, reads)
	}
}

func TestRetainedRootBoundAndCancellation(t *testing.T) {
	t.Parallel()
	start := time.Now()
	limit, stop := context.WithTimeout(t.Context(), 20*time.Second)
	defer stop()
	calls := 0
	_, err := inspectRetainedRoot(limit, func(ctx context.Context) error { return ctx.Err() }, func(context.Context) (resourceguard.View, error) {
		calls++
		return resourceguard.View{}, &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: 401}
	})
	if elapsed := time.Since(start); err == nil || limit.Err() != nil || elapsed < 16*time.Second || calls > 9 || calls < 2 {
		t.Fatalf("unexpected retained Root bound: reads=%d time=%v err=%v", calls, elapsed, err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	_, err = inspectRetainedRoot(ctx, func(context.Context) error { return nil }, func(context.Context) (resourceguard.View, error) {
		cancel()
		return resourceguard.View{}, &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: 401}
	})
	if !errors.Is(err, context.Canceled) {
		t.Fatal(err)
	}
}
