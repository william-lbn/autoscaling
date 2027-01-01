package cpureader

import (
	"context"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

func TestCPUReadEmptyBindingHasNoPartialSample(t *testing.T) {
	var r *Reader
	zero := journal.Binding{}
	got, stage, err := r.ObserveUsageWithStage(context.Background(), zero, "")
	if got != nil || stage != "binding" || err == nil {
		t.Fatal("missing identity accepted")
	}
	if got, err := r.ObserveUsage(context.Background(), zero, ""); got != nil || err == nil {
		t.Fatal("public reader accepted a failed challenge")
	}
}
