//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"fmt"
	"reflect"
)

const compactNativeRoleScope = "compact-original-native-role-identity-v1"

// Only the read side of the original two-leaf interface is shared with
// Compute and arrays. Compact prepares those leaves under its own journals.
func (g *Guard) observeCompactNativeRolesLocked(ctx context.Context, source SourceConfig, runtime []byte,
	state *lockedState) (NormalSplitTopologyResult, error) {
	var zero NormalSplitTopologyResult
	if ctx == nil || ctx.Err() != nil || state == nil || source.CompactBoot == nil || source.Config != g.config ||
		source.Config.ExecutionModel != TrustedControllerExecutionModel {
		return zero, ErrUnknown
	}
	real, ok := g.kernel.(*linuxKernel)
	if !ok {
		return zero, ErrUnknown
	}
	actualSource, actualRaw, err := runtimeSource()
	if err != nil || !reflect.DeepEqual(actualSource, source) || !bytes.Equal(actualRaw, runtime) ||
		matchSealedFile(FixedSealedRuntimePath, runtime) != nil {
		return zero, fmt.Errorf("%w: original compact native role source changed", ErrUnknown)
	}
	r, err := state.load()
	if err != nil || r == nil || r.Bootstrap == nil || !r.Bootstrap.Applied ||
		!r.Bootstrap.SystemPlacementObserved || r.Original != nil || r.Held != nil ||
		sameBootstrapSource(source, r.Bootstrap.Original) != nil || r.validate(r.Identity) != nil {
		return zero, fmt.Errorf("%w: compact native role requires original Root bootstrap", ErrUnknown)
	}
	if err := checkOriginalCompactKernelRoles(state, source, runtime, r.Identity); err != nil {
		return zero, err
	}
	observed, err := real.ReadBounds(r.Identity, source.Limits)
	if err != nil || observed.matchesLimits(r.Identity, source.Limits) != nil ||
		observed.systemPlacementMatches(source.Limits.SystemMemoryMaxBytes) != nil {
		return zero, fmt.Errorf("%w: Compact native role current Root bounds differ", ErrUnknown)
	}
	physical, err := readCompactGuestPhysical(r.Identity, *source.CompactBoot, uint64(observed.GuestMemTotalBytes))
	if err != nil {
		return zero, err
	}
	receipt, err := readOriginalCompactPhysicalWitness(state, runtime, physical)
	if err != nil {
		return zero, err
	}
	root, err := readOriginalCompactRootBootstrap(state, r.Bootstrap.Original, receipt)
	if err != nil {
		return zero, err
	}
	split, err := readOriginalCompactRoleCgroups(state, real, runtime, r.Identity, receipt.PhysicalSHA256, source.Limits)
	if err != nil {
		return zero, err
	}
	return NormalSplitTopologyResult{ProtocolVersion: 1, Scope: compactNativeRoleScope,
		CompletionSHA256: root.RoleCompletionSHA, Current: split}, nil
}
