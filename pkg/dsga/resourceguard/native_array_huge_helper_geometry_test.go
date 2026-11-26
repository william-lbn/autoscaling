package resourceguard

import (
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func TestNativeArrayProviderHelperMustFitOneGranule(t *testing.T) {
	p := nativeBirthPolicy{ArrayProvider: hugeArrayPolicyFixture(), ArrayHelperProtocolVersion: 2, ArrayHelperPath: fixedArrayHelperPath, ArrayHelperELFSHA256: strings.Repeat("ab", 32), ArrayHelperAddressSpaceMaxBytes: 1 << 20, ArrayHelperMemlockUpperBytes: 128 << 10, ArrayHelperReserveBytes: 256 << 10}
	require.Error(t, validateNativeArrayHelperPolicy(p, true))
	p.ArrayHelperAddressSpaceMaxBytes = 4 << 20
	require.NoError(t, validateNativeArrayHelperPolicy(p, true))
}
