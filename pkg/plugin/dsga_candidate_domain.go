package plugin

import (
	"context"
	"errors"
	"reflect"
	"slices"
	"strings"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	typed "k8s.io/client-go/kubernetes/typed/core/v1"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	vmclient "github.com/neondatabase/autoscaling/neonvm/client/clientset/versioned"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostscheduler"
)

// Never surface API errors, VM annotations or Runner arguments in scheduler events.
var (
	errUnverifiedRunner = errors.New("Host domain missing and original VM identity unconfirmed")
	errManagedDomain    = errors.New("managed Runner requires a verified Host domain")
)

type originalVMReader struct {
	pods typed.CoreV1Interface
	vms  vmclient.Interface
}

// Only the scheduling framework calls this guard. Reserve may see an assumed
// NodeName. An observation of a previously bound Pod is a distinct call path.
func (s *PluginState) requireCandidateHost(ctx context.Context, pod *core.Pod, node string) error {
	if s.host != nil && s.host.HasNode(node) {
		return nil // original CheckPlacementPreview / Reserve still mandatory
	}
	owner, candidate, err := originalCandidate(pod)
	if err != nil || !candidate {
		return err
	}
	r := s.originalVMReader
	if r.pods == nil || r.vms == nil {
		return errUnverifiedRunner
	}
	bounded, cancel := context.WithTimeout(ctx, hostscheduler.HostOperationTimeout)
	defer cancel()
	current, err := r.pods.Pods(pod.Namespace).Get(bounded, pod.Name, metav1.GetOptions{})
	if err != nil || !samePendingRunner(pod, current) {
		return errUnverifiedRunner
	}
	vm, err := r.vms.NeonvmV1().VirtualMachines(pod.Namespace).Get(bounded, owner.Name, metav1.GetOptions{})
	if err != nil {
		return errUnverifiedRunner
	}
	return allowLegacyVM(pod.Namespace, owner, vm)
}

// The immutable managed Runner command is a deny-only signal even if a Pod
// loses its owner. Labels, names and finalizers cannot authorize a fallback.
func originalCandidate(p *core.Pod) (metav1.OwnerReference, bool, error) {
	var none metav1.OwnerReference
	if p == nil {
		return none, false, errUnverifiedRunner
	}
	for _, c := range p.Spec.Containers {
		if c.Name == "neonvm-runner" && slices.Contains(c.Command, "-dsga-resource") {
			return none, false, errManagedDomain
		}
	}
	vm, owned := vmv1.VirtualMachineOwnerForPod(p)
	migration, _, migrating := vmv1.MigrationOwnerForPod(p)
	for _, ref := range p.OwnerReferences {
		if (ref.Kind == "VirtualMachine" || ref.Kind == "VirtualMachineMigration") &&
			strings.HasPrefix(ref.APIVersion, vmv1.SchemeGroupVersion.Group+"/") &&
			ref.APIVersion != vmv1.SchemeGroupVersion.String() {
			return none, false, errUnverifiedRunner
		}
	}
	if !owned && !migrating {
		return none, false, nil
	} // ordinary Pod
	if !owned || vm.Name == "" || vm.UID == "" || p.Name == "" || p.Namespace == "" || p.UID == "" || p.ResourceVersion == "" {
		return none, false, errUnverifiedRunner
	}
	vmControls := vm.Controller != nil && *vm.Controller
	if migrating {
		// Existing legacy migrations identify both VM and migration. Exactly one
		// controls each Pod. Never grant an exception for a migration-only owner.
		if len(p.OwnerReferences) != 2 || migration.Name == "" || migration.UID == "" ||
			vmControls == (migration.Controller != nil && *migration.Controller) {
			return none, false, errUnverifiedRunner
		}
	} else if len(p.OwnerReferences) != 1 || !vmControls {
		return none, false, errUnverifiedRunner
	}
	return vm, true, nil
}

func samePendingRunner(expected, current *core.Pod) bool {
	if expected == nil || current == nil || current.UID != expected.UID || current.Name != expected.Name ||
		current.Namespace != expected.Namespace || current.Spec.SchedulerName != expected.Spec.SchedulerName ||
		current.Spec.NodeName != "" || current.DeletionTimestamp != nil ||
		current.Status.Phase == core.PodFailed || current.Status.Phase == core.PodSucceeded ||
		!reflect.DeepEqual(current.OwnerReferences, expected.OwnerReferences) {
		return false
	}
	_, candidate, err := originalCandidate(current)
	return candidate && err == nil
}

func allowLegacyVM(namespace string, ref metav1.OwnerReference, vm *vmv1.VirtualMachine) error {
	if vm == nil || vm.Namespace != namespace || vm.Name != ref.Name || vm.UID != ref.UID ||
		vm.ResourceVersion == "" || vm.DeletionTimestamp != nil {
		return errUnverifiedRunner
	}
	if vm.Spec.DSGABootstrap != nil {
		return errManagedDomain
	}
	if held, err := vm.DSGABootstrapHeld(); err != nil || held {
		return errUnverifiedRunner
	}
	return nil
}
