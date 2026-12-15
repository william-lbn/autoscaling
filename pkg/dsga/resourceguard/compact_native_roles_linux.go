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
// Only deterministic policy targets survive between calls. Never retain
// a live observation or a journal result. Rebind to the exact sealed bytes
// inside every transaction, including non-Begin array operations.
type compactRolePlan struct {
	runtimeSHA string
	controls   NormalV1KernelAllocatorControls
	policy     NormalSplitTopologyPolicy
}

func deriveCompactRolePlan(raw []byte, source SourceConfig) (*compactRolePlan, error) {
	controls, err := compactKernelRoleTargets(raw, source)
	if err != nil {
		return nil, err
	}
	policy, err := compactInitialRolePolicy(raw, source.Limits)
	if err != nil {
		return nil, err
	}
	return &compactRolePlan{physicalDigest(raw), controls, policy}, nil
}
func (p *compactRolePlan) matches(raw []byte) bool {
	return p != nil && p.runtimeSHA == physicalDigest(raw)
}

// Only pre-exec Begin needs the empty PG group in addition to the current
// role checks. Both predicates run against one fresh kernel sample under
// the original resource flock. No evidence is retained between RPCs.
func (g *Guard) observeCompactRolesLocked(ctx context.Context, in normalSplitInputs,
	state *lockedState, begin *record, boundsDone func()) (NormalSplitTopologyResult, error) {
	var zero NormalSplitTopologyResult
	source, runtime := in.source, in.compactRuntime
	if ctx == nil || ctx.Err() != nil || state == nil || source.CompactBoot == nil || source.Config != g.config ||
		source.Config.ExecutionModel != TrustedControllerExecutionModel {
		return zero, ErrUnknown
	}
	real, ok := g.kernel.(*linuxKernel)
	if !ok {
		return zero, ErrUnknown
	}
	actualSource, actualRaw, err := runtimeSource()
	if err != nil || !reflect.DeepEqual(actualSource, source) || !bytes.Equal(actualRaw, runtime) || !in.compactPlan.matches(actualRaw) ||
		matchSealedFile(FixedSealedRuntimePath, runtime) != nil {
		return zero, fmt.Errorf("%w: original compact native role source changed", ErrUnknown)
	}
	r, err := state.load()
	if err != nil || r == nil || r.Bootstrap == nil || !r.Bootstrap.Applied ||
		!r.Bootstrap.SystemPlacementObserved || r.Original != nil || r.Held != nil ||
		sameBootstrapSource(source, r.Bootstrap.Original) != nil || r.validate(r.Identity) != nil {
		return zero, fmt.Errorf("%w: compact native role requires original Root bootstrap", ErrUnknown)
	}
	if err := checkCompactKernelTargets(state, runtime, r.Identity, in.compactPlan.controls); err != nil {
		return zero, err
	}
	observed, err := readCompactRoleBounds(real, r, begin, source.Limits)
	if err != nil {
		return zero, err
	}
	if boundsDone != nil {
		boundsDone()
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
	split, err := readCompactRoleCgroupsWithPolicy(state, real, runtime, r.Identity, receipt.PhysicalSHA256, in.compactPlan.policy)
	if err != nil {
		return zero, err
	}
	if begin != nil {
		// The flock serializes journal writers, not Linux task changes. Use the
		// final independent topology read to reject intervening drift.
		if err := compactBeginFinal(ctx, split, r.Identity, source.Limits); err != nil {
			return zero, err
		}
	}
	return NormalSplitTopologyResult{ProtocolVersion: 1, Scope: compactNativeRoleScope,
		CompletionSHA256: root.RoleCompletionSHA, Current: split}, nil
}

func readCompactRoleBounds(k kernel, current, begin *record, limits Limits) (Evidence, error) {
	if begin != nil && (current.Birth != nil || current.Original != nil || current.Held != nil || !reflect.DeepEqual(current, begin)) {
		return Evidence{}, fmt.Errorf("%w: compact Begin journal changed", ErrUnknown)
	}
	observed, err := k.ReadBounds(current.Identity, limits)
	if err != nil {
		return Evidence{}, fmt.Errorf("%w: Compact native role current Root bounds differ", ErrUnknown)
	}
	if begin != nil {
		err = bootstrapMatches(observed, current.Identity, limits)
	} else {
		err = observed.matchesLimits(current.Identity, limits)
	}
	if err != nil || observed.systemPlacementMatches(limits.SystemMemoryMaxBytes) != nil {
		return Evidence{}, fmt.Errorf("%w: Compact native role current Root bounds differ", ErrUnknown)
	}
	return observed, nil
}

func compactBeginFinal(ctx context.Context, s NormalSplitTopologySnapshot, id Identity, l Limits) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if s.Identity != id || !s.Parent.Empty || s.Parent.MemoryMaxBytes != l.MemoryMaxBytes ||
		s.Parent.MemoryCurrentBytes > l.MemoryMaxBytes || s.Parent.SwapCurrentBytes != 0 || s.Parent.SwapMaxBytes != 0 ||
		s.Parent.PidsMaxTasks != l.PidsMaxTasks || s.Private == nil || !s.Private.Empty || s.Arrays == nil || !s.Arrays.Empty {
		return fmt.Errorf("%w: compact Begin final topology differs", ErrUnknown)
	}
	return nil
}
