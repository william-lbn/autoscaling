package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/owner"
	"github.com/neondatabase/autoscaling/pkg/dsga/pgexec"
)

func TestRecoveryBindingStrict(t *testing.T) {
	b := binding{VM: "vm", Compute: "writer", Boot: 9007199254740993, Epoch: 4, Sequence: 57, Holder: holderDigest("holder-1"), Journal: digest([]byte("journal"))}
	body, err := json.Marshal(b)
	if err != nil {
		t.Fatal(err)
	}
	got, err := parseBinding(bytes.NewReader(body))
	if err != nil || got != b {
		t.Fatal("lossy binding")
	}
	s := string(body)
	for _, bad := range []string{
		strings.Replace(s, `"owner_epoch":"4"`, `"owner_epoch":"04"`, 1),
		strings.Replace(s, `"pg_boot_id":"9007199254740993"`, `"pg_boot_id":9007199254740993`, 1),
		strings.Replace(s, `"sequence":"57"`, `"sequence":"0"`, 1),
		strings.Replace(s, b.Holder, strings.ToUpper(b.Holder), 1),
		strings.Replace(s, b.Journal, b.Journal[:63], 1),
		`{"action":"begin",` + s[1:], `{"vm_uid":"vm",` + s[1:], s + s, s + strings.Repeat(" ", 4096),
	} {
		if _, err := parseBinding(strings.NewReader(bad)); err == nil {
			t.Fatal("noncanonical or ambiguous target accepted")
		}
	}
}

func TestRecoveryPlanBound(t *testing.T) {
	p := intent{Target: binding{VM: "v", Compute: "c", Boot: 1, Epoch: 2, Sequence: 3, Holder: holderDigest("holder"), Journal: digest([]byte("state"))},
		Action: control.CoordinationRecoverServiceLifecycle, Selector: digest([]byte("close"))}
	key := p.fingerprint()
	if got, ok := mode([]string{"apply", key}); !ok || got != key {
		t.Fatal("invalid plan")
	}
	if got, ok := mode([]string{"plan"}); !ok || got != "" {
		t.Fatal("invalid read mode")
	}
	for _, args := range [][]string{nil, {"apply"}, {"apply", strings.ToUpper(key)}, {"plan", key}, {"begin", key}, {"apply", key, "retry"}} {
		if _, ok := mode(args); ok {
			t.Fatal("unexpected action")
		}
	}
	for _, edit := range []func(*intent){
		func(x *intent) { x.Target.Epoch++ }, func(x *intent) { x.Target.Boot++ }, func(x *intent) { x.Target.Sequence++ },
		func(x *intent) { x.Target.VM += "x" }, func(x *intent) { x.Target.Compute += "x" }, func(x *intent) { x.Target.Holder = holderDigest("next") },
		func(x *intent) { x.Target.Journal = digest(nil) }, func(x *intent) { x.Selector = digest(nil) }, func(x *intent) { x.Action = control.CoordinationState },
	} {
		changed := p
		edit(&changed)
		if changed.fingerprint() == key {
			t.Fatal("plan left a field unbound")
		}
	}
}

func TestRecoveryOwnerStateBinding(t *testing.T) {
	m, _ := idleSelectionInput(t)
	raw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	b := binding{VM: m.PGInstance.VMUID, Compute: m.PGInstance.ComputeInstanceID, Boot: m.PGInstance.PGBootID, Epoch: m.Owner.Epoch,
		Holder: holderDigest(m.Owner.HolderID), Journal: digest(raw), Sequence: m.Sequence}
	r := owner.CoordinationResult{ProtocolVersion: 1, Instance: b.target().Owner.Instance, OwnerEpoch: b.Epoch, Progress: pgexec.Idle, State: &m}
	data, err := json.Marshal(r)
	if err != nil {
		t.Fatal(err)
	}
	if v, err := checkedResult(data, b, false); err != nil || v == nil {
		t.Fatal("original state rejected")
	}
	if _, err := checkedResult(data, b, true); err == nil {
		t.Fatal("read cannot be a write receipt")
	}
	for _, edit := range []func(*binding){
		func(y *binding) { y.Boot++ }, func(y *binding) { y.Epoch++ }, func(y *binding) { y.Sequence++ },
		func(y *binding) { y.Holder = holderDigest("another") }, func(y *binding) { y.Journal = digest(nil) },
	} {
		changed := b
		edit(&changed)
		if _, err := checkedResult(data, changed, false); err == nil {
			t.Fatal("foreign receipt")
		}
	}
}
