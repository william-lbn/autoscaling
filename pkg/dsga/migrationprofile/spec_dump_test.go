package migrationprofile

import (
	"context"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestPortableDefinitionRejectsOldOrAlteredSourceSpecDump(t *testing.T) {
	f := profileReaderFixture(t)
	snapshot, err := f.reader.Observe(context.Background(), f.store)
	require.NoError(t, err)
	require.NoError(t, snapshot.ValidateVMSpec(&f.vm.Spec))
	old := f.vm.Spec.DeepCopy()
	old.DSGABootstrap.MigrationProfile = nil
	require.Error(t, snapshot.ValidateVMSpec(old))
	changed := f.vm.Spec.DeepCopy()
	changed.Guest.CPUs.Use++
	require.Error(t, snapshot.ValidateVMSpec(changed))
	require.Error(t, snapshot.ValidateVMSpec(nil))
	var missing *Snapshot
	require.Error(t, missing.ValidateVMSpec(&f.vm.Spec))
}
