package qualificationissuer

import (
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
			err := checkHugeBootWindow(first, o, a, func() (journal.Model, error) { calls++; return last, nil })
			if err != want || calls != reads {
				t.Fatalf("err=%v reads=%d", err, calls)
			}
		})
	}
}
