package hostscheduler

import "testing"

func TestHostUpgradeNeverBootstrapsMissingLedger(t *testing.T) {
	for _, upgrade := range []NodeConfig{
		{PlacementFloorUpgradeMode: OrdinaryPlacementFloorSnapshot},
		{CPUAccountingUpgradeMode: CPUAccountingUpgradeSnapshot},
		{MemoryAccountingUpgradeMode: MemoryAccountingUpgradeSnapshot},
		{CPUAccountingUpgradeMode: CPUAccountingUpgradeSnapshot, MemoryAccountingUpgradeMode: MemoryAccountingUpgradeSnapshot},
	} {
		for _, initial := range []NodeConfig{
			{InitializeMode: KubernetesSnapshotBootstrap},
			{InitializeAtResourceVersion: "old-version"},
		} {
			row := upgrade
			row.InitializeMode = initial.InitializeMode
			row.InitializeAtResourceVersion = initial.InitializeAtResourceVersion
			if got, err := row.bootstrapVersion(); err == nil || got != "" {
				t.Fatalf("upgrade granted a new domain for %+v", row)
			}
		}
	}
}

func TestHostBootstrapVersionKeepsFreshInstallModes(t *testing.T) {
	for _, row := range []NodeConfig{
		{InitializeMode: KubernetesSnapshotBootstrap},
		{InitializeAtResourceVersion: "approved-version"},
	} {
		if got, err := row.bootstrapVersion(); err != nil || got != row.InitializeAtResourceVersion {
			t.Fatalf("first initialization changed: %q, %v", got, err)
		}
	}
	if _, err := (NodeConfig{}).bootstrapVersion(); err == nil {
		t.Fatal("missing initialization policy accepted")
	}
}
