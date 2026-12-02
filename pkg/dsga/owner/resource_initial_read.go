package owner

import (
	"context"
	"errors"
	"net/http"
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"k8s.io/klog/v2"
)

// inspectRetainedRoot waits for an already issued grant on this lease to become
// usable at the Guest. Only the read of the previously bound Root can repeat.
func inspectRetainedRoot(ctx context.Context, current func(context.Context) error, inspect func(context.Context) (resourceguard.View, error)) (resourceguard.View, error) {
	const interval = 2 * time.Second
	const deadline = 16 * time.Second
	bounded := ctx
	for attempt := 1; ; attempt++ {
		if err := current(bounded); err != nil {
			return resourceguard.View{}, err
		}
		view, err := inspect(bounded)
		if err == nil {
			if attempt > 1 {
				klog.InfoS("DSGA retained Root read confirmed", "attempt", attempt)
			}
			return view, nil
		}
		var failure *resourceguard.ClientError
		if !errors.As(err, &failure) || failure.Code != "response_unconfirmed" || failure.HTTPStatus != http.StatusUnauthorized {
			return resourceguard.View{}, err
		}
		if attempt == 1 {
			var cancel context.CancelFunc
			bounded, cancel = context.WithTimeout(ctx, deadline)
			defer cancel()
		}
		klog.InfoS("DSGA retained Root read denied", "http_status", failure.HTTPStatus, "attempt", attempt)
		select {
		case <-bounded.Done():
			if ctx.Err() != nil {
				return resourceguard.View{}, ctx.Err()
			}
			return resourceguard.View{}, err
		case <-time.After(interval):
		}
	}
}
