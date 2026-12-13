//go:build linux

package resourceguard

import (
	"context"
	"testing"
	"time"
)

func TestNativeRPCBudgetKeepsCallerDeadline(t *testing.T) {
	deadline := time.Now().Add(150 * time.Millisecond)
	ctx, cancel := context.WithDeadline(context.Background(), deadline)
	defer cancel()
	r := newNativeRPCTiming(ctx, "array")
	if r.deadline != deadline || r.acquiredMS != -1 || r.validatedMS != -1 || r.sourceMS != -1 || r.traceStartMS != -1 || r.driverMS != -1 || r.moveStartMS != -1 || r.moveDoneMS != -1 || r.finalMS != -1 || r.traceDoneMS != -1 {
		t.Fatal("wrong deadline or checkpoint")
	}
	r.acquired()
	r.validated()
	if r.acquiredMS < 0 || r.validatedMS < r.acquiredMS || r.sourceMS != -1 {
		t.Fatal("lock stages out of order")
	}
}
