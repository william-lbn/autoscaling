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

// Only the original, non-retriable HugeTLB rejection can carry a sub-check.
// Never print the VM, journal values, PG identity or an upstream error.
type hugeBootConflict string

func (hugeBootConflict) Error() string { return ErrGuestHugePhysicalSourceRequired.Error() }
func (hugeBootConflict) Unwrap() error { return ErrGuestHugePhysicalSourceRequired }

// HugeBootDiagnostic returns a fixed terminal code for the collector. The
// ordinary stage and reason are still used for classification and retries.
func HugeBootDiagnostic(err error) string {
	var f *collectionFailure
	if !errors.As(err, &f) || f.stage != "gather_guest_huge_root" {
		return ""
	}
	code, ok := f.cause.(hugeBootConflict)
	if !ok {
		return ""
	}
	switch code {
	case "root_boot", "owner_instance", "owner_boot", "journal_instance", "journal_boot",
		"binding_guard", "owner_transition", "refresh_invalid", "refresh_stale",
		"refresh_identity", "refresh_binding":
		return string(code)
	}
	return ""
}

func hugeBootCollectionFailure(detail string, err error) error {
	if detail != "" && err == ErrGuestHugePhysicalSourceRequired {
		err = hugeBootConflict(detail)
	}
	return &collectionFailure{"gather_guest_huge_root", err}
}

// Read the journal again only if discovery spanned the initial resource bind
// or a forward owner transition. Discard the mixed observation even on success.
func checkHugeBootWindow(m journal.Model, o localcontrol.OwnerBinding, a resourceguard.GuestQualificationArtifact, refresh func() (journal.Model, error)) (string, error) {
	root := a.GuestHugeRoot
	switch {
	case root == nil || root.PGBootID == 0:
		return "root_boot", ErrGuestHugePhysicalSourceRequired
	case o.Instance.VMUID != a.Identity.VMUID || o.Instance.ComputeInstanceID != a.Identity.ComputeInstanceID:
		return "owner_instance", ErrGuestHugePhysicalSourceRequired
	case o.Instance.PGBootID != 0 && o.Instance.PGBootID != root.PGBootID:
		return "owner_boot", ErrGuestHugePhysicalSourceRequired
	case m.PGInstance != nil && (m.PGInstance.VMUID != a.Identity.VMUID || m.PGInstance.ComputeInstanceID != a.Identity.ComputeInstanceID):
		return "journal_instance", ErrGuestHugePhysicalSourceRequired
	case m.PGInstance != nil && m.PGInstance.PGBootID != root.PGBootID:
		return "journal_boot", ErrGuestHugePhysicalSourceRequired
	}
	if m.ResourceIdentity != nil && m.Owner.Epoch == o.OwnerEpoch {
		err := hugeBootBinding(m, o, a)
		if err == ErrGuestHugePhysicalSourceRequired {
			return "binding_guard", err
		}
		return "", err
	}
	if m.Incarnation != a.Incarnation || m.VMUID != a.Identity.VMUID || m.Owner.Epoch > o.OwnerEpoch ||
		m.ResourceIdentity != nil && *m.ResourceIdentity != a.Identity || o.OwnerEpoch == 0 || o.OwnerEpoch != root.IssuerFloorEpoch {
		return "owner_transition", ErrGuestHugePhysicalSourceRequired
	}
	fresh, err := refresh()
	if err == ErrGuestHugePhysicalSourceRequired {
		return "refresh_invalid", err
	}
	if err != nil {
		return "", err
	}
	if fresh.Sequence <= m.Sequence {
		return "refresh_stale", ErrGuestHugePhysicalSourceRequired
	}
	if fresh.Owner.Epoch != o.OwnerEpoch || fresh.ResourceIdentity == nil ||
		*fresh.ResourceIdentity != a.Identity || fresh.VMUID != m.VMUID || fresh.Incarnation != m.Incarnation {
		return "refresh_identity", ErrGuestHugePhysicalSourceRequired
	}
	if m.PGInstance != nil && fresh.PGInstance == nil {
		return "refresh_binding", ErrGuestHugePhysicalSourceRequired
	}
	if err = hugeBootBinding(fresh, o, a); err != nil {
		if err == ErrGuestHugePhysicalSourceRequired {
			return "refresh_binding", err
		}
		return "", err
	}
	return "", ErrGuestHugeBindingPending
}
