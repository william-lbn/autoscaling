package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

func inspectionBinding(t *testing.T, m *journal.Model) binding {
	t.Helper()
	raw, err := json.Marshal(m)
	checkSelectionStep(t, err)
	return binding{VM: m.PGInstance.VMUID, Compute: m.PGInstance.ComputeInstanceID, Boot: m.PGInstance.PGBootID,
		Epoch: m.Owner.Epoch, Holder: holderDigest(m.Owner.HolderID), Sequence: m.Sequence, Journal: digest(raw)}
}

// Exercise data validation only. This does not open the management socket,
// claim a file or stand in for a real Owner recovery.
func TestInspectOriginalBinding(t *testing.T) {
	before, fact := confirmationClosed(t)
	start, err := before.StartServiceReopenObserved(before.Owner, fact.ContextSHA256, confirmationRead(fact.Observed))
	checkSelectionStep(t, err)
	done := confirmationComplete(t, before, start)
	first, current := inspectionBinding(t, &before), inspectionBinding(t, &done)
	sel, err := recoverySelector(&before)
	checkSelectionStep(t, err)
	key := (intent{Target: first, Action: control.CoordinationRecoverServiceLifecycle, Selector: sel}).fingerprint()
	body, err := json.Marshal(before)
	checkSelectionStep(t, err)
	encode := func(target binding, b []byte) []byte {
		out, err := json.Marshal(map[string]any{"original": first, "current": target,
			"before_base64": base64.StdEncoding.EncodeToString(b)})
		checkSelectionStep(t, err)
		return out
	}
	good := encode(current, body)
	got, err := parseInspection(bytes.NewReader(good), key)
	checkSelectionStep(t, err)
	if got.current != current || got.prior.Target != first || got.prior.Selector != sel ||
		!got.current.matches(&done) || confirmRecovery(got.before, &done) != nil {
		t.Fatal("missing original transition")
	}
	for _, edit := range []func(*binding){
		func(b *binding) { b.Holder = holderDigest("different") },
		func(b *binding) { b.Epoch++ }, func(b *binding) { b.Boot++ },
		func(b *binding) { b.Compute += "x" }, func(b *binding) { b.VM += "x" },
		func(b *binding) { b.Sequence = first.Sequence }, func(b *binding) { b.Journal = first.Journal },
	} {
		changed := current
		edit(&changed)
		if _, err := parseInspection(bytes.NewReader(encode(changed, body)), key); err == nil {
			t.Fatal("accepted stale or replacement owner state")
		}
	}
	if _, err := parseInspection(bytes.NewReader(good), digest(nil)); err == nil {
		t.Fatal("accepted a different plan")
	}
	for _, bad := range [][]byte{
		encode(current, []byte("{}")),
		append([]byte(`{"original":{},`), good[1:]...),
		append([]byte(`{"action":"apply",`), good[1:]...),
		append(bytes.Clone(good), []byte("{}")...),
		bytes.Replace(good, []byte("before_base64"), []byte("Before_Base64"), 1),
	} {
		if _, err := parseInspection(bytes.NewReader(bad), key); err == nil {
			t.Fatal("accepted incomplete or ambiguous archive")
		}
	}
}

func TestInspectOriginalNeverApplies(t *testing.T) {
	key := digest([]byte("plan"))
	for _, args := range [][]string{{"inspect"}, {"inspect", key}, {"inspect", key, "apply"}, {"inspect", strings.ToUpper(key)}} {
		if _, ok := mode(args); ok {
			t.Fatal("inspection accepted by dispatcher")
		}
	}
}
