package owner

import (
	"errors"
	"net/http"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func TestIdleRootRecoveryResponseClassification(t *testing.T) {
	transient := &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: http.StatusServiceUnavailable}
	status, part := idleRootResponseContext(transient)
	if status != http.StatusServiceUnavailable || part != "http_status" {
		t.Fatalf("unexpected safe HTTP context %d %q", status, part)
	}
	cases := []struct {
		name  string
		stage string
		err   error
		want  bool
	}{
		{"temporary original state", "root_state_read", transient, true},
		{"temporary original process", "root_process_read", transient, true},
		{"different authority", "root_state_read", &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: http.StatusUnauthorized}, false},
		{"ambiguous successful envelope", "root_state_read", &resourceguard.ClientError{Code: "response_unconfirmed", HTTPStatus: http.StatusOK}, false},
		{"same error outside Root", "qualification_read", transient, false},
		{"joined mismatch", "root_state_read", errors.Join(transient, errors.New("qualification differs")), false},
		{"guest identity drift", "root_state_read", &resourceguard.ClientError{Code: "guest_identity_changed"}, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := transientIdleRootResponse(tc.stage, tc.err); got != tc.want {
				t.Fatalf("automatic recovery classification got %t, want %t", got, tc.want)
			}
		})
	}
}

func TestIdleRootRecoveryRetainsOriginalClosureBoundary(t *testing.T) {
	actor := journal.Owner{Epoch: 3, HolderID: "original"}
	instance := control.Instance{VMUID: "original-vm", ComputeInstanceID: "original-compute", PGBootID: 13}
	selection := &idleRootRecovery{owner: actor, instance: instance, selector: "original-selector"}
	original := func() journal.Model {
		return journal.Model{Owner: actor, PGInstance: &instance, ServiceClosure: &journal.ServiceClosure{
			Origin: actor, Reason: "idle_source_unconfirmed", Phase: journal.Settled, CommandSHA256: selection.selector,
			Request: control.AdmissionRequest{Instance: instance}, Receipt: &control.AdmissionResponse{Disposition: control.AdmissionApplied},
		}}
	}
	if !selection.matches(original()) {
		t.Fatal("exact same closed Owner/PG is not eligible")
	}
	cases := []struct {
		name   string
		change func(*journal.Model)
	}{
		{"new Owner", func(m *journal.Model) { m.Owner.Epoch++ }},
		{"new PG birth", func(m *journal.Model) { next := *m.PGInstance; next.PGBootID++; m.PGInstance = &next }},
		{"suspension", func(m *journal.Model) { m.ServiceClosure.SuspensionOperation = "suspend" }},
		{"other closure", func(m *journal.Model) { m.ServiceClosure.CommandSHA256 = "other-selector" }},
		{"unknown original close", func(m *journal.Model) { m.ServiceClosure.Phase = journal.Unconfirmed }},
		{"original reopen", func(m *journal.Model) { m.ServiceClosure.Reopen = &journal.ServiceReopen{} }},
		{"open native status", func(m *journal.Model) { m.ServiceClosure.Receipt.Observed.AdmissionOpen = true }},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			m := original()
			tc.change(&m)
			if selection.matches(m) {
				t.Fatal("automatic recovery accepted a changed closed boundary")
			}
		})
	}
}
