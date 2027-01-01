package vmguard

import (
	"encoding/json"
	"sync"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

func repeatedPublication(t *testing.T, seq control.Uint64) (string, Birth, budget.ObjectRef) {
	t.Helper()
	id := fixtureIdentity()
	ref := fixtureCommand(id).BindingClaim
	b := Birth{ProtocolVersion: 1, Identity: id, StateClaim: budget.ObjectRef{Name: "runner-state", UID: "state-uid"}}
	v := View{ProtocolVersion: 1, Identity: id, BindingClaim: ref, Sequence: seq, Floor: journal.Owner{HolderID: "initial-owner", Epoch: 1}}
	raw, err := json.Marshal(Publication{ProtocolVersion: 1, Identity: id, BindingClaim: &ref, State: &v})
	if err != nil {
		t.Fatal(err)
	}
	return string(raw), b, ref
}

func TestRunnerValidationSequenceAndChange(t *testing.T) {
	var c runnerValidation
	a, b, r := repeatedPublication(t, 1)
	d, _, _ := repeatedPublication(t, 2)
	for _, body := range []string{a, a, d, d, a} {
		got, err := c.publication(body, b, r)
		want := control.Uint64(1)
		if body == d {
			want = 2
		}
		if err != nil || got.sequence != want || !got.bindingAgrees {
			t.Fatalf("wrong published position: %v %v", got, err)
		}
	}
}
func TestRunnerValidationUntrustedChange(t *testing.T) {
	var c runnerValidation
	a, b, r := repeatedPublication(t, 1)
	if _, err := c.publication(a, b, r); err != nil {
		t.Fatal(err)
	}
	first := c.lastPublication.Load()
	if first == nil {
		t.Fatal("no successful decode")
	}
	for _, prefix := range []string{"\"extra\":1,", "\"protocol_version\":1,", "\"state\":null,"} {
		if _, err := c.publication("{"+prefix+a[1:], b, r); err == nil {
			t.Fatal("unknown or duplicate field accepted")
		}
		if c.lastPublication.Load() != first {
			t.Fatal("failed read replaced verified bytes")
		}
	}
	other := b
	other.Identity.NodeUID = "different-node"
	if _, err := c.publication(a, other, r); err == nil {
		t.Fatal("stale identity")
	}
	other = b
	other.StateClaim.UID = ""
	if _, err := c.publication(a, other, r); err == nil {
		t.Fatal("invalid original state")
	}
	r.UID = "other-ref"
	if got, err := c.publication(a, b, r); err == nil && got.bindingAgrees {
		t.Fatal("stale binding")
	}
}

func TestRunnerValidationImmutableModeAndProof(t *testing.T) {
	b := Birth{InitialMode: &InitialBootstrapMode{Scope: "first"}}
	ref := budget.ObjectRef{Name: "birth", UID: "original"}
	p := InitialBootstrapPublication{Scope: "ordinary", CompletedEntryJSON: []byte("original")}
	first := verifiedCompletion{birth: retainedBirth(b), ref: ref, proof: p}
	if !first.same(b, ref, p) {
		t.Fatal("lost source")
	}
	b.InitialMode.Scope = "changed"
	if first.same(b, ref, p) {
		t.Fatal("retained caller mode")
	}
	b.InitialMode.Scope = "first"
	p.Completion.HostStageSHA256 = "changed"
	if first.same(b, ref, p) {
		t.Fatal("ignored changed completion")
	}
	p = first.proof
	ref.UID = "new-uid"
	if first.same(b, ref, p) {
		t.Fatal("ignored binding UID")
	}
}

func TestRunnerValidationParallelReaders(t *testing.T) {
	var c runnerValidation
	a, b, r := repeatedPublication(t, 1)
	d, _, _ := repeatedPublication(t, 2)
	var wg sync.WaitGroup
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			for j := 0; j < 8; j++ {
				n := (i + j) % 2
				p, err := c.publication([]string{a, d}[n], b, r)
				if err != nil || p.sequence != control.Uint64(n+1) || !p.bindingAgrees {
					t.Errorf("reader got %v / %v", p, err)
					return
				}
			}
		}(i)
	}
	wg.Wait()
}
func TestRunnerValidationEmptyCannotCoverState(t *testing.T) {
	var c runnerValidation
	a, b, r := repeatedPublication(t, 1)
	empty, err := json.Marshal(Publication{ProtocolVersion: 1, Identity: b.Identity})
	if err != nil {
		t.Fatal(err)
	}
	for _, body := range []string{string(empty), a, string(empty)} {
		got, err := c.publication(body, b, r)
		if err != nil || (body == a) != (got.sequence > 0) {
			t.Fatalf("state changed: %v %v", got, err)
		}
		fresh, err := (*runnerValidation)(nil).publication(body, b, r)
		if err != nil || got != fresh {
			t.Fatal("uncached and scoped results differ")
		}
	}
}
