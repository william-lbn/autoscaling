package qualificationissuer

import (
	"errors"

	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/localcontrol"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

// ErrGuestHugeBindingPending is only returned by read-only discovery. Never
// accept an unbound endpoint in either capture or the publication path.
var ErrGuestHugeBindingPending = errors.New("initial HugeTLB PG binding not yet visible")

func hugeBootBinding(m journal.Model, owner localcontrol.OwnerBinding, a resourceguard.GuestQualificationArtifact) error {
	root, got := a.GuestHugeRoot, owner.Instance
	if root == nil || root.PGBootID == 0 || got.VMUID != a.Identity.VMUID || got.ComputeInstanceID != a.Identity.ComputeInstanceID ||
		(got.PGBootID != 0 && got.PGBootID != root.PGBootID) {
		return ErrGuestHugePhysicalSourceRequired
	}
	bound := m.PGInstance
	if bound != nil && (bound.VMUID != got.VMUID || bound.ComputeInstanceID != got.ComputeInstanceID || bound.PGBootID != root.PGBootID) {
		return ErrGuestHugePhysicalSourceRequired
	}
	if bound != nil && got.PGBootID != 0 {
		return nil
	}

	// The journal was sampled before the Root read. BindPG and endpoint
	// registration can straddle the read. Only an untouched first boot can
	// wait for them, and only within the existing automatic collection budget.
	if m.VMUID != got.VMUID || m.Incarnation != a.Incarnation || m.ResourceIdentity == nil || *m.ResourceIdentity != a.Identity ||
		owner.OwnerEpoch == 0 || m.Owner.Epoch != owner.OwnerEpoch || root.IssuerFloorEpoch != owner.OwnerEpoch ||
		m.HighWater != nil || m.Active != nil || len(m.History) > 0 || m.ExpiredResults != 0 || m.Migration != nil ||
		m.InitialHeld != nil || m.BudgetHeld != nil || m.CapacityHeld != nil || m.BudgetBoundary != nil ||
		m.ServiceClosure != nil || m.ServiceLifecycle != nil || m.RetainedCoverage != nil || m.RuntimeBinding != nil {
		return ErrGuestHugePhysicalSourceRequired
	}
	return ErrGuestHugeBindingPending
}

// Read the journal again only if discovery spanned the initial resource bind
// or a forward owner transition. Discard the mixed observation even on success.
func checkHugeBootWindow(m journal.Model, o localcontrol.OwnerBinding, a resourceguard.GuestQualificationArtifact, refresh func() (journal.Model, error)) error {
	root := a.GuestHugeRoot
	if root == nil || root.PGBootID == 0 || o.Instance.VMUID != a.Identity.VMUID || o.Instance.ComputeInstanceID != a.Identity.ComputeInstanceID ||
		o.Instance.PGBootID != 0 && o.Instance.PGBootID != root.PGBootID ||
		m.PGInstance != nil && (m.PGInstance.PGBootID != root.PGBootID || m.PGInstance.VMUID != a.Identity.VMUID || m.PGInstance.ComputeInstanceID != a.Identity.ComputeInstanceID) {
		return ErrGuestHugePhysicalSourceRequired
	}
	if m.ResourceIdentity != nil && m.Owner.Epoch == o.OwnerEpoch {
		return hugeBootBinding(m, o, a)
	}
	if m.Incarnation != a.Incarnation || m.VMUID != a.Identity.VMUID || m.Owner.Epoch > o.OwnerEpoch ||
		m.ResourceIdentity != nil && *m.ResourceIdentity != a.Identity || o.OwnerEpoch == 0 || o.OwnerEpoch != root.IssuerFloorEpoch {
		return ErrGuestHugePhysicalSourceRequired
	}
	fresh, err := refresh()
	if err != nil {
		return err
	}
	if fresh.Sequence <= m.Sequence || fresh.Owner.Epoch != o.OwnerEpoch || fresh.ResourceIdentity == nil ||
		*fresh.ResourceIdentity != a.Identity || fresh.VMUID != m.VMUID || fresh.Incarnation != m.Incarnation ||
		m.PGInstance != nil && fresh.PGInstance == nil {
		return ErrGuestHugePhysicalSourceRequired
	}
	if err = hugeBootBinding(fresh, o, a); err != nil {
		return err
	}
	return ErrGuestHugeBindingPending
}
