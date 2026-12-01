package bootprotocol

import (
	"strings"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestGuestHugeKernelBindsOriginalNormalHostReference(t *testing.T) {
	ref := metadataWireReference(t)
	ref.ProfileID = GuestHugePhysicalKernelProfileID
	freeze := func(build string) {
		ref.Prepared.Challenge.KernelBuildSHA256 = build
		ref.Movable.Challenge.Preboot = ref.Prepared
		var err error
		ref.Movable.PreparedReceiptSHA256, err = ref.Prepared.SHA256()
		require.NoError(t, err)
		ref.Completion.Challenge = ref.Movable.Challenge
		ref.Completion.MovableReceiptSHA256, err = ref.Movable.SHA256()
		require.NoError(t, err)
	}
	freeze(GuestHugePhysicalKernelSHA256)
	require.NoError(t, ref.Validate())
	freeze(NormalMemoryOriginMetadataKernelSHA256)
	require.Error(t, ref.Validate())
	freeze(strings.Repeat("1", 64))
	require.Error(t, ref.Validate())
}
