//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"testing"
	"time"
)

func TestCompactPlanBoundToRuntime(t *testing.T) {
	source := compactBindingSource(t)
	raw := compactRoleRuntimeFixture(t, source)
	plan, err := deriveCompactRolePlan(raw, source)
	if err != nil || !plan.matches(raw) {
		t.Fatal(err)
	}
	if plan.controls.PIDMax != source.CompactBoot.PIDHardLimit || plan.policy.InitialArraysMemoryMaxBytes != 33554432 {
		t.Fatal("wrong targets")
	}
	raw[len(raw)-1] ^= 1
	if plan.matches(raw) || (*compactRolePlan)(nil).matches(raw) {
		t.Fatal("drift accepted")
	}
}
func TestCompactReadYieldsBeforeBounds(t *testing.T) {
	g, k, _ := fixtureGuard(t)
	counted := &countedCompactKernel{fixtureKernel: k}
	g.kernel = counted
	g.compactBegins.enter()
	done := g.compactBegins.pending()
	g.compactBegins.enter()
	if _, err := g.inspectWhenIdle(context.Background()); err != errCompactBeginPending {
		t.Fatal(err)
	}
	g.compactBegins.leave()
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
	defer cancel()
	if _, err := g.InspectState(ctx); !errors.Is(err, context.DeadlineExceeded) || counted.reads != 0 {
		t.Fatal(err, counted.reads)
	}
	g.compactBegins.leave()
	select {
	case <-done:
	default:
		t.Fatal("last Begin did not wake readers")
	}
	if g.compactBegins.pending() != nil {
		t.Fatal("gate retained")
	}
	if _, err := g.InspectState(context.Background()); err == nil || err.Error() != "original resource bootstrap missing" {
		t.Fatal("reader did not revalidate journal", err)
	}
}
