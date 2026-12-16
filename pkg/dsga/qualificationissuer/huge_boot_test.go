package qualificationissuer

import (
	"errors"
	"fmt"
	"testing"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/localcontrol"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

func TestHugeBootBinding(t *testing.T) {
	hard, wait := ErrGuestHugePhysicalSourceRequired, ErrGuestHugeBindingPending
	for _, tc := range []struct {
		name   string
		absent bool
		ep, pg control.Uint64
		want   error
	}{
		{"ready", false, 42, 42, nil}, {"no_journal", true, 42, 42, wait}, {"recovery", false, 0, 42, wait}, {"both_pending", true, 0, 42, wait},
		{"ep_changed", true, 41, 42, hard}, {"pg_changed", false, 0, 41, hard}, {"nil_root", true, 0, 42, hard}, {"epoch", true, 0, 42, hard},
		{"old_write", true, 0, 42, hard}, {"active", false, 0, 42, hard}, {"incarnation", true, 42, 42, hard}, {"root_floor", true, 42, 42, hard},
		{"compute", true, 42, 42, hard}, {"other_vm", false, 42, 42, hard}, {"journal_compute", false, 42, 42, hard}, {"zero_root", true, 0, 42, hard},
		{"old_budget", false, 0, 42, hard}, {"prior_binding", false, 0, 42, hard}, {"lost_resource", true, 42, 42, hard},
	} {
		t.Run(tc.name, func(t *testing.T) {
			id := resourceguard.Identity{VMUID: "vm-a", ComputeInstanceID: "ci-a"}
			a := resourceguard.GuestQualificationArtifact{Identity: id, Incarnation: "one", GuestHugeRoot: &resourceguard.GuestHugeQualificationRoot{PGBootID: 42, IssuerFloorEpoch: 4}}
			o := localcontrol.OwnerBinding{ProtocolVersion: 1, Instance: control.CoordinationBinding{VMUID: "vm-a", ComputeInstanceID: "ci-a", PGBootID: tc.ep}, OwnerEpoch: 4}
			m := journal.Model{VMUID: "vm-a", Incarnation: "one", ResourceIdentity: &id}
			m.Owner.Epoch = 4
			if !tc.absent {
				m.PGInstance = &control.Instance{VMUID: "vm-a", ComputeInstanceID: "ci-a", PGBootID: tc.pg}
			}
			switch tc.name {
			case "epoch":
				m.Owner.Epoch++
			case "root_floor":
				a.GuestHugeRoot.IssuerFloorEpoch++
			case "old_write":
				m.HighWater = &control.Key{}
			case "active":
				m.Active = &journal.Operation{}
			case "incarnation":
				m.Incarnation = "two"
			case "compute":
				o.Instance.ComputeInstanceID = "ci-b"
			case "other_vm":
				o.Instance.VMUID = "vm-b"
			case "nil_root":
				a.GuestHugeRoot = nil
			case "zero_root":
				a.GuestHugeRoot.PGBootID = 0
			case "journal_compute":
				m.PGInstance.ComputeInstanceID = "ci-b"
			case "old_budget":
				m.InitialHeld = &journal.HeldInitialBudget{}
			case "prior_binding":
				m.RuntimeBinding = &journal.RuntimeBinding{}
			case "lost_resource":
				m.ResourceIdentity = nil
			}
			if err := hugeBootBinding(m, o, a); err != tc.want {
				t.Fatalf("got %v want %v", err, tc.want)
			}
		})
	}
}
func TestHugeBootDiscoveryWindow(t *testing.T) {
	id := resourceguard.Identity{VMUID: "vm-a", ComputeInstanceID: "ci-a"}
	a := resourceguard.GuestQualificationArtifact{Identity: id, Incarnation: "one", GuestHugeRoot: &resourceguard.GuestHugeQualificationRoot{PGBootID: 42, IssuerFloorEpoch: 4}}
	o := localcontrol.OwnerBinding{ProtocolVersion: 1, Instance: control.CoordinationBinding{VMUID: "vm-a", ComputeInstanceID: "ci-a", PGBootID: 42}, OwnerEpoch: 4}
	stable := journal.Model{VMUID: "vm-a", Incarnation: "one", ResourceIdentity: &id, Sequence: 6}
	stable.Owner.Epoch = 4
	stable.PGInstance = &control.Instance{VMUID: "vm-a", ComputeInstanceID: "ci-a", PGBootID: 42}
	for _, name := range []string{"complete", "resource", "owner", "still-stale", "replaced", "nonzero-conflict", "conflict-after", "rollback", "epoch-regressed"} {
		t.Run(name, func(t *testing.T) {
			first, last := stable, stable
			first.Sequence = 5
			first.Owner.Epoch = 3
			want, reads := ErrGuestHugePhysicalSourceRequired, 1
			switch name {
			case "complete":
				first = stable
				reads = 0
				want = nil
			case "resource":
				first.Owner.Epoch = 4
				first.ResourceIdentity = nil
				first.PGInstance = nil
				want = ErrGuestHugeBindingPending
			case "owner":
				want = ErrGuestHugeBindingPending
			case "still-stale":
				last.Owner.Epoch = 3
			case "replaced":
				last.Incarnation = "next"
			case "nonzero-conflict":
				bad := *stable.PGInstance
				bad.PGBootID++
				first.PGInstance = &bad
				reads = 0
			case "conflict-after":
				bad := *stable.PGInstance
				bad.PGBootID++
				last.PGInstance = &bad
			case "rollback":
				last.Sequence = 5
			case "epoch-regressed":
				first.Owner.Epoch = 5
				reads = 0
			}
			calls := 0
			_, err := checkHugeBootWindow(first, o, a, func() (journal.Model, error) { calls++; return last, nil })
			if err != want || calls != reads {
				t.Fatalf("err=%v reads=%d", err, calls)
			}
		})
	}
}

func TestHugeBootDiagnosticPreservesBindingAndReadBudget(t *testing.T) {
	for _, name := range []string{
		"root_boot", "owner_instance", "owner_boot", "journal_instance", "journal_boot",
		"binding_guard", "owner_transition", "refresh_invalid", "refresh_stale", "refresh_identity", "refresh_binding",
		"ready", "waiting", "mixed", "api",
	} {
		t.Run(name, func(t *testing.T) {
			id := resourceguard.Identity{VMUID: "private-vm", ComputeInstanceID: "private-compute"}
			a := resourceguard.GuestQualificationArtifact{Identity: id, Incarnation: "private-generation", GuestHugeRoot: &resourceguard.GuestHugeQualificationRoot{PGBootID: 42, IssuerFloorEpoch: 4}}
			o := localcontrol.OwnerBinding{ProtocolVersion: 1, Instance: control.CoordinationBinding{VMUID: id.VMUID, ComputeInstanceID: id.ComputeInstanceID, PGBootID: 42}, OwnerEpoch: 4}
			first := journal.Model{VMUID: id.VMUID, Incarnation: a.Incarnation, ResourceIdentity: &id, Sequence: 5}
			first.Owner.Epoch = 4
			first.PGInstance = &control.Instance{VMUID: id.VMUID, ComputeInstanceID: id.ComputeInstanceID, PGBootID: 42}
			last := first
			last.Sequence++
			reads, want, code := 0, ErrGuestHugePhysicalSourceRequired, name
			var source error
			switch name {
			case "root_boot":
				a.GuestHugeRoot.PGBootID = 0
			case "owner_instance":
				o.Instance.ComputeInstanceID = "another"
			case "owner_boot":
				o.Instance.PGBootID++
			case "journal_instance":
				first.PGInstance.VMUID = "another"
			case "journal_boot":
				first.PGInstance.PGBootID++
			case "binding_guard":
				o.Instance.PGBootID = 0
				first.InitialHeld = &journal.HeldInitialBudget{}
			case "owner_transition":
				first.Owner.Epoch++
			case "ready":
				want, code = nil, ""
			case "waiting":
				first.PGInstance = nil
				want, code = ErrGuestHugeBindingPending, ""
			default:
				first.Owner.Epoch--
				reads = 1
				switch name {
				case "refresh_invalid":
					source = ErrGuestHugePhysicalSourceRequired
				case "refresh_stale":
					last.Sequence = first.Sequence
				case "refresh_identity":
					last.Incarnation = "another"
				case "refresh_binding":
					last.PGInstance = nil
				case "mixed":
					want, code = ErrGuestHugeBindingPending, ""
				case "api":
					source = errors.New("private API error")
					want, code = source, ""
				default:
					t.Fatal("unexpected test")
				}
			}
			calls := 0
			detail, err := checkHugeBootWindow(first, o, a, func() (journal.Model, error) { calls++; return last, source })
			if detail != code || err != want || calls != reads {
				t.Fatalf("code=%q error=%v reads=%d", detail, err, calls)
			}
			if err == nil {
				return
			}
			wrapped := hugeBootCollectionFailure(detail, err)
			if !errors.Is(wrapped, want) || wrapped.Error() != want.Error() ||
				CollectionStage(wrapped) != "gather_guest_huge_root" ||
				HugeBootDiagnostic(fmt.Errorf("outer: %w", wrapped)) != code {
				t.Fatal("classification or bounded detail changed")
			}
		})
	}
	for _, err := range []error{
		hugeBootCollectionFailure("private\nvalue", ErrGuestHugePhysicalSourceRequired),
		hugeBootCollectionFailure("owner_boot", ErrGuestHugeBindingPending),
		&collectionFailure{"gather_guest_root", hugeBootConflict("owner_boot")},
		hugeBootConflict("owner_boot"), ErrGuestHugePhysicalSourceRequired, nil,
	} {
		if HugeBootDiagnostic(err) != "" {
			t.Fatal("unexpected detail escaped")
		}
	}
}
