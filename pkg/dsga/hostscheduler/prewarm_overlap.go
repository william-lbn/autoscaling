package hostscheduler

import (
	"context"
	"fmt"
	"reflect"

	core "k8s.io/api/core/v1"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// PrewarmPlacementRef is a selection of an already placed source or
// target. It carries object identities and cannot supply capacity values.
type PrewarmPlacementRef struct {
	NodeName  string
	NodeUID   string
	LeaseUID  string
	Namespace string
	PodName   string
	PodUID    string
	VMUID     string
}

type PrewarmHeldPlacement struct {
	Reference    PrewarmPlacementRef
	NodeSequence control.Uint64
	Placement    hostguard.Placement
}

type PrewarmOverlap struct {
	OperationDigest       string
	ProviderAuthorization control.PrewarmProviderAuthorization
	Source                PrewarmHeldPlacement
	Target                PrewarmHeldPlacement
}

type overlapReadback struct {
	held       PrewarmHeldPlacement
	podVersion string
	vmVersion  string
	authorized control.PrewarmProviderAuthorization
}

type originalPrewarmOverlap struct {
	intent     control.PrewarmIntent
	planDigest string
}

func (s originalPrewarmOverlap) authorize(checkpoint *control.PrewarmCheckpoint) (control.PrewarmProviderAuthorization, bool) {
	var none control.PrewarmProviderAuthorization
	if checkpoint == nil || checkpoint.Validate() != nil || checkpoint.Intent != s.intent {
		return none, false
	}
	switch checkpoint.Phase {
	case "dispatch_pending":
		return none, true
	case control.PrewarmProviderDispatchPending:
		provider := checkpoint.ProviderAuthorization()
		if provider.PlanSHA256 == s.planDigest {
			return provider, true
		}
	}
	return none, false
}

func (p PrewarmPlacementRef) validate() error {
	for _, id := range []string{p.NodeName, p.NodeUID, p.LeaseUID, p.Namespace, p.PodName, p.PodUID, p.VMUID} {
		if control.ValidateID(id, "original overlap placement") != nil {
			return fmt.Errorf("original prewarm placement reference is incomplete")
		}
	}
	return nil
}

// VerifyPrewarmOverlap reuses the complete scheduler ledger for both live Pods.
// Prewarm executes on the target and retains the source's current placement
// throughout the read. Source service identity remains with its lifecycle Owner.
func (s *Service) VerifyPrewarmOverlap(
	ctx context.Context,
	intent control.PrewarmIntent,
	plan control.PrewarmProviderPlan,
	source, target PrewarmPlacementRef,
) (PrewarmOverlap, error) {
	if err := plan.Validate(intent); err != nil {
		return PrewarmOverlap{}, err
	}
	err := validatePrewarmOverlapRefs(intent.Key.Instance.VMUID, source, target)
	if err != nil {
		return PrewarmOverlap{}, err
	}
	ctx, cancel := context.WithTimeout(ctx, HostOperationTimeout)
	defer cancel()
	first, err := s.readPrewarmPlacement(ctx, source, nil)
	if err != nil {
		return PrewarmOverlap{}, err
	}
	next, err := s.readPrewarmPlacement(ctx, target, &originalPrewarmOverlap{intent: intent, planDigest: plan.OperationDigest})
	if err != nil {
		return PrewarmOverlap{}, err
	}
	last, err := s.readPrewarmPlacement(ctx, source, nil)
	if err != nil {
		return PrewarmOverlap{}, err
	}
	if err := confirmPrewarmOverlapSource(first, last); err != nil {
		return PrewarmOverlap{}, err
	}
	return PrewarmOverlap{
		OperationDigest: plan.OperationDigest, ProviderAuthorization: next.authorized,
		Source: last.held, Target: next.held,
	}, nil
}

func validatePrewarmOverlapRefs(originalVM string, source, target PrewarmPlacementRef) error {
	if source.validate() != nil || target.validate() != nil || target.VMUID != originalVM ||
		source.VMUID == target.VMUID || source.PodUID == target.PodUID {
		return fmt.Errorf("overlap requires distinct original source and target physical placements")
	}
	return nil
}

func confirmPrewarmOverlapSource(first, last overlapReadback) error {
	// Other workloads may advance this Node's sequence in between. Only the
	// source Pod/VM and its own full capacity row must remain identical.
	if first.held.Reference != last.held.Reference || first.podVersion != last.podVersion ||
		first.vmVersion != last.vmVersion || !reflect.DeepEqual(first.held.Placement, last.held.Placement) {
		return fmt.Errorf("original prewarm source changed during overlap verification")
	}
	return nil
}

func (s *Service) readPrewarmPlacement(ctx context.Context, ref PrewarmPlacementRef, prewarm *originalPrewarmOverlap) (overlapReadback, error) {
	var zero overlapReadback
	d, ok := s.domains[ref.NodeName]
	if !ok || string(d.config.Binding.NodeUID) != ref.NodeUID || string(d.config.Binding.LeaseUID) != ref.LeaseUID {
		return zero, fmt.Errorf("original prewarm Node/Lease binding changed")
	}
	pod, err := s.readAllocationPod(ctx, d.config, ref.Namespace, ref.PodName)
	if err != nil {
		return zero, err
	}
	if string(pod.UID) != ref.PodUID || pod.Spec.NodeName != ref.NodeName || pod.Status.Phase != core.PodRunning {
		return zero, fmt.Errorf("original prewarm Runner is not placed and running")
	}
	pod, expected, vm, err := s.allocation(ctx, d.config, pod, 0)
	if err != nil {
		return zero, err
	}
	if vm == nil || !expected.Managed || expected.VMUID != ref.VMUID ||
		vm.Status.PodName != pod.Name || vm.Status.Node != ref.NodeName || pod.Status.Phase != core.PodRunning {
		return zero, fmt.Errorf("original prewarm VM did not retain this Runner")
	}
	var authorized control.PrewarmProviderAuthorization
	if prewarm != nil {
		b := journal.Binding{Namespace: vm.Namespace, Name: vm.Name, VMUID: vm.UID, Incarnation: expected.Incarnation}
		wal, err := s.models.Inspect(vm, b)
		if err != nil {
			return zero, err
		}
		state := wal.State()
		checkpoint, err := wal.Prewarm()
		var valid bool
		authorized, valid = prewarm.authorize(checkpoint)
		if err != nil || !valid ||
			state.Owner.Epoch != prewarm.intent.Key.IssuerEpoch || state.ServiceClosure != nil || state.Active != nil || state.MigrationBlocksResources() ||
			state.InitialHeld == nil && state.BudgetHeld == nil && state.CapacityHeld == nil {
			return zero, fmt.Errorf("original prewarm owner checkpoint changed")
		}
	}
	snapshot, err := d.store.Load(ctx)
	if err != nil {
		return zero, err
	}
	if err = checkProfile(snapshot, d.config); err != nil {
		return zero, err
	}
	ledger := snapshot.State()
	held, err := ledger.Placement(ref.PodUID)
	if err != nil || !coversOriginalPrewarmAllocation(held, expected) {
		return zero, fmt.Errorf("original prewarm placement is not fully held")
	}
	if err = d.store.CheckPlacement(ctx, snapshot, held, nil); err != nil {
		return zero, err
	}
	return overlapReadback{
		held:       PrewarmHeldPlacement{Reference: ref, NodeSequence: ledger.Sequence, Placement: held},
		podVersion: pod.ResourceVersion, vmVersion: vm.ResourceVersion, authorized: authorized,
	}, nil
}

func coversOriginalPrewarmAllocation(held, expected hostguard.Placement) bool {
	if held.MemoryBytes < expected.MemoryBytes || held.CommittedCPUMillicores < expected.CommittedCPUMillicores {
		return false
	}
	// Settlements and barriers stay on the durable row and are checked by
	// CheckPlacement. All original physical dimensions must still agree.
	held.MemoryBytes = expected.MemoryBytes
	held.CommittedCPUMillicores = expected.CommittedCPUMillicores
	held.Settled, held.Barrier = nil, nil
	return reflect.DeepEqual(held, expected)
}
