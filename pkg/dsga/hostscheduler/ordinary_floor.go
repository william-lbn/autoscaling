package hostscheduler

import (
	"context"
	"fmt"

	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
)

// The normal reconciliation runs first, so an ordinary Pod rolled by Helm is
// charged or retired by its existing owner protocol before the version write.
func (s *Service) upgradeOrdinaryPlacementFloor(ctx context.Context, d domain) error {
	snapshot, err := d.store.Load(ctx)
	if err != nil {
		return err
	}
	if err := checkProfile(snapshot, d.config); err != nil {
		return err
	}
	if snapshot.State().ProtocolVersion == 10 {
		return nil
	}
	if d.config.PlacementFloorUpgradeMode != OrdinaryPlacementFloorSnapshot || snapshot.State().ProtocolVersion != 5 {
		return fmt.Errorf("ordinary placement floor transition requires an explicit original v5 domain")
	}

	versions := make(map[string]string)
	cursor := ""
	for {
		page, err := s.assignedPage(ctx, d.config.Binding.NodeName, cursor)
		if err != nil {
			return err
		}
		for i := range page.Items {
			pod := &page.Items[i]
			if hostguard.UnprotectedTerminalOrdinary(pod) {
				continue
			}
			id := string(pod.UID)
			if id == "" || pod.ResourceVersion == "" || versions[id] != "" {
				return fmt.Errorf("ordinary placement snapshot contains missing or duplicate Pod identity")
			}
			versions[id] = pod.ResourceVersion
		}
		if len(versions) > hostguard.MaxPlacements {
			return fmt.Errorf("ordinary placement snapshot exceeds bounded Host ledger")
		}
		cursor = page.Continue
		if cursor == "" {
			break
		}
	}
	_, err = d.store.UpgradeOrdinaryPlacementFloor(ctx, snapshot, versions)
	return err
}
