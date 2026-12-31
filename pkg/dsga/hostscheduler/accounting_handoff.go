package hostscheduler

import (
	"context"
	"errors"
	"fmt"
	"reflect"
	"slices"

	core "k8s.io/api/core/v1"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
)

// A rollout can leave a protected terminal Pod on the source ledger while a
// replacement is already bound. Neither is a valid input to a blind conversion.
// Resolve one source-ledger transaction, then discard this entire snapshot.
var errUpgradeInventoryChanged = errors.New("host upgrade reconciled an ordinary Pod; reload the fenced ledger")

type upgradeWork struct {
	retire *core.Pod
	charge *core.Pod
}

func ordinaryUpgradePod(p *core.Pod) bool {
	_, vm := vmv1.VirtualMachineOwnerForPod(p)
	_, _, migration := vmv1.MigrationOwnerForPod(p)
	if vm || migration {
		return false
	}
	for _, ref := range p.OwnerReferences {
		if ref.Kind == "VirtualMachine" || ref.Kind == "VirtualMachineMigration" {
			return false
		}
	}
	return true
}

// A LIST discovers work only. The existing retirement and reservation paths
// read the identities and stop evidence again and perform the fenced writes.
func planUpgradeWork(m hostguard.Model, pods []core.Pod) (upgradeWork, error) {
	var none, work upgradeWork
	if m.Placements == nil || m.Profile == nil || (m.ProtocolVersion != 10 && m.ProtocolVersion != 11) || m.Binding.NodeName == "" {
		return none, fmt.Errorf("upgrade requires an initialized source ledger")
	}
	rows := make(map[string]hostguard.Placement, len(*m.Placements))
	names := make(map[string]string, len(*m.Placements))
	for _, r := range *m.Placements {
		rows[r.PodUID] = r
		names[r.Namespace+"/"+r.PodName] = r.PodUID
	}
	for i := range pods {
		p := &pods[i]
		uid := string(p.UID)
		if uid == "" || p.Name == "" || p.Namespace == "" || p.ResourceVersion == "" || p.Spec.NodeName != m.Binding.NodeName {
			return none, fmt.Errorf("upgrade discovery lost assigned Pod identity")
		}
		if old, ok := names[p.Namespace+"/"+p.Name]; ok && old != uid {
			return none, fmt.Errorf("upgrade requires original Pod UID before name reuse")
		}
		r, charged := rows[uid]
		if charged && (r.Namespace != p.Namespace || r.PodName != p.Name) {
			return none, fmt.Errorf("upgrade Pod name differs from recorded UID")
		}
		terminal := p.Status.Phase == core.PodSucceeded || p.Status.Phase == core.PodFailed
		if !charged {
			if terminal {
				continue
			} // history is not evidence that any row can be removed
			if p.DeletionTimestamp != nil || !ordinaryUpgradePod(p) || p.Annotations[hostguard.RetirementAnnotation] != "" {
				return none, fmt.Errorf("unaccounted assigned Pod requires independent lifecycle reconciliation")
			}
			if work.charge == nil {
				work.charge = p
			}
			continue
		}
		if !terminal {
			continue
		} // live or terminating rows still require the normal full verification
		if r.Managed || r.VMUID != "" || r.VMName != "" || r.Incarnation != "" || r.Barrier != nil || r.Settled != nil ||
			!ordinaryUpgradePod(p) || !slices.Contains(p.Finalizers, hostguard.PodProtectionFinalizer) {
			return none, fmt.Errorf("upgrade cannot retire a managed or unprotected placement")
		}
		if _, err := hostguard.TerminalPodDigest(p); err != nil && p.Annotations[hostguard.OrdinaryStopSourceAnnotation] == "" {
			return none, fmt.Errorf("upgrade retained placement without authoritative stop: %w", err)
		}
		if work.retire == nil {
			work.retire = p
		}
	}
	if work.retire != nil {
		work.charge = nil
	}
	return work, nil
}

func (s *Service) reconcileUpgradePods(ctx context.Context, d domain, fenced *hostguard.Snapshot) error {
	m := fenced.State()
	var action upgradeWork
	for cursor := ""; ; {
		if err := ctx.Err(); err != nil {
			return err
		}
		page, err := s.assignedPage(ctx, d.config.Binding.NodeName, cursor)
		if err != nil {
			return fmt.Errorf("list bound Pods before host upgrade: %w", err)
		}
		chunk, err := planUpgradeWork(m, page.Items)
		if err != nil {
			return err
		}
		if chunk.retire != nil {
			action = chunk
			break
		}
		if action.charge == nil && chunk.charge != nil {
			action.charge = chunk.charge.DeepCopy()
		}
		if page.Continue == "" {
			break
		}
		cursor = page.Continue
	}
	if action.retire != nil {
		if err := s.retirePod(ctx, d, action.retire); err != nil {
			return fmt.Errorf("retire original ordinary Pod before host upgrade: %w", err)
		}
		return errUpgradeInventoryChanged
	}
	if action.charge == nil {
		return nil
	}
	// Charge an already bound ordinary workload under the original profile.
	// Do not grant placement, initialize a ledger or change the target profile.
	source := d.config
	source.Profile = *m.Profile
	p, row, vm, err := s.allocation(ctx, source, action.charge, 0)
	if err != nil {
		return err
	}
	if vm != nil || !ordinaryUpgradePod(p) || p.Spec.NodeName != m.Binding.NodeName ||
		p.ResourceVersion != action.charge.ResourceVersion || p.Annotations[hostguard.RetirementAnnotation] != "" {
		return fmt.Errorf("ordinary upgrade source changed before protection")
	}
	protected, err := s.protectPod(ctx, p)
	if err != nil {
		return err
	}
	current, check, owner, err := s.allocation(ctx, source, protected, 0)
	if err != nil {
		return err
	}
	if owner != nil || !ordinaryUpgradePod(current) || current.Spec.NodeName != m.Binding.NodeName ||
		current.ResourceVersion != protected.ResourceVersion || !reflect.DeepEqual(row, check) ||
		current.Annotations[hostguard.RetirementAnnotation] != "" {
		return fmt.Errorf("ordinary upgrade source changed after protection")
	}
	if _, _, err = d.store.HoldPlacement(ctx, fenced, check); err != nil {
		return fmt.Errorf("charge bound ordinary Pod before host upgrade: %w", err)
	}
	return errUpgradeInventoryChanged
}
