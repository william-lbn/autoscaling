package owner

import (
	"context"
	"errors"
	"testing"
	"testing/synctest"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func TestRetainedRootGrantWindow(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		checked, reads := 0, 0
		view, err := inspectRetainedRoot(t.Context(), func(context.Context) error { checked++; return nil }, func(context.Context) (resourceguard.View, error) {
			reads++
			if time.Since(start) < 8*time.Second {
				return resourceguard.View{}, &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: 401}
			}
			return resourceguard.View{ProtocolVersion: 1}, nil
		})
		if err != nil || view.ProtocolVersion != 1 || reads != 5 || reads != checked {
			t.Fatalf("view=%v err=%v reads=%d checks=%d", view.ProtocolVersion, err, reads, checked)
		}
	})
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
	synctest.Test(t, func(t *testing.T) {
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
	})
}

func TestRetainedRootBoundAndCancellation(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		start := time.Now()
		calls := 0
		_, err := inspectRetainedRoot(t.Context(), func(ctx context.Context) error { return ctx.Err() }, func(context.Context) (resourceguard.View, error) {
			calls++
			return resourceguard.View{}, &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: 401}
		})
		if err == nil || time.Since(start) != 16*time.Second || calls > 9 || calls < 2 {
			t.Fatalf("unbounded reads %d time=%v err=%v", calls, time.Since(start), err)
		}
		ctx, cancel := context.WithCancel(t.Context())
		_, err = inspectRetainedRoot(ctx, func(context.Context) error { return nil }, func(context.Context) (resourceguard.View, error) {
			cancel()
			return resourceguard.View{}, &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: 401}
		})
		if !errors.Is(err, context.Canceled) {
			t.Fatal(err)
		}
	})
}
