package plugin

import (
	"context"
	"testing"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

func TestCandidateDomainIdentity(t *testing.T) {
	yes := true
	owner := metav1.OwnerReference{APIVersion: vmv1.SchemeGroupVersion.String(), Kind: "VirtualMachine", Name: "test-vm", UID: "test-vm-uid", Controller: &yes}
	pod := &core.Pod{ObjectMeta: metav1.ObjectMeta{Name: "runner", Namespace: "test", UID: "test-pod-uid", ResourceVersion: "7", OwnerReferences: []metav1.OwnerReference{owner}}}
	pod.Spec.SchedulerName = "scheduler"
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Name: owner.Name, Namespace: pod.Namespace, UID: owner.UID, ResourceVersion: "9"}}
	var state PluginState
	t.Run("ordinary-with-finalizer-and-similar-labels", func(t *testing.T) {
		ordinary := pod.DeepCopy()
		ordinary.OwnerReferences = []metav1.OwnerReference{{Kind: "Job", APIVersion: "batch/v1", Controller: &yes}}
		ordinary.Labels = map[string]string{vmv1.VirtualMachineNameLabel: owner.Name}
		ordinary.Finalizers = []string{"test/protection"}
		if err := state.requireCandidateHost(context.Background(), ordinary, "candidate"); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("legacy-requires-verified-source", func(t *testing.T) {
		if err := state.requireCandidateHost(context.Background(), pod, "candidate"); err != errUnverifiedRunner {
			t.Fatal(err)
		}
		if err := allowLegacyVM(pod.Namespace, owner, vm); err != nil {
			t.Fatal(err)
		}
	})
	t.Run("missing-owner-cannot-hide-managed-command", func(t *testing.T) {
		runner := pod.DeepCopy()
		runner.OwnerReferences = nil
		runner.Spec.Containers = []core.Container{{Name: "neonvm-runner", Command: []string{"runner", "-dsga-resource", "test"}}}
		if err := state.requireCandidateHost(context.Background(), runner, "candidate"); err != errManagedDomain {
			t.Fatal(err)
		}
	})
	t.Run("assumed-node-is-not-a-bound-event", func(t *testing.T) {
		assumed := pod.DeepCopy()
		assumed.Spec.NodeName = "candidate"
		if err := state.requireCandidateHost(context.Background(), assumed, "candidate"); err != errUnverifiedRunner {
			t.Fatal(err)
		}
		if !samePendingRunner(assumed, pod) || samePendingRunner(pod, assumed) {
			t.Fatal("API binding must decide")
		}
	})
	t.Run("migration-owner-must-include-original-vm", func(t *testing.T) {
		source := pod.DeepCopy()
		migration := metav1.OwnerReference{APIVersion: owner.APIVersion, Kind: "VirtualMachineMigration", Name: "migration", UID: "test-migration-uid"}
		source.OwnerReferences = append(source.OwnerReferences, migration)
		if _, candidate, err := originalCandidate(source); !candidate || err != nil {
			t.Fatal(err)
		}
		source.OwnerReferences = []metav1.OwnerReference{migration}
		if _, _, err := originalCandidate(source); err != errUnverifiedRunner {
			t.Fatal(err)
		}
	})
	for name, mutate := range map[string]func(*core.Pod){
		"uid":           func(p *core.Pod) { p.UID = "replacement" },
		"delete":        func(p *core.Pod) { p.DeletionTimestamp = &metav1.Time{} },
		"owners":        func(p *core.Pod) { p.OwnerReferences = append(p.OwnerReferences, owner) },
		"controller":    func(p *core.Pod) { p.OwnerReferences[0].Controller = nil },
		"owner-version": func(p *core.Pod) { p.OwnerReferences[0].APIVersion = vmv1.SchemeGroupVersion.Group + "/v99" },
		"scheduler":     func(p *core.Pod) { p.Spec.SchedulerName = "other" },
		"terminal":      func(p *core.Pod) { p.Status.Phase = core.PodFailed },
	} {
		t.Run("pod-"+name, func(t *testing.T) {
			other := pod.DeepCopy()
			mutate(other)
			if samePendingRunner(pod, other) {
				t.Fatal("accepted a changed pod")
			}
		})
	}
	for name, mutate := range map[string]func(*vmv1.VirtualMachine){
		"uid":         func(v *vmv1.VirtualMachine) { v.UID = "replacement" },
		"namespace":   func(v *vmv1.VirtualMachine) { v.Namespace = "other" },
		"version":     func(v *vmv1.VirtualMachine) { v.ResourceVersion = "" },
		"deleted":     func(v *vmv1.VirtualMachine) { v.DeletionTimestamp = &metav1.Time{} },
		"managed":     func(v *vmv1.VirtualMachine) { v.Spec.DSGABootstrap = &vmv1.DSGABootstrap{} },
		"broken-mode": func(v *vmv1.VirtualMachine) { v.Annotations = map[string]string{control.ModeAnnotation: ""} },
	} {
		t.Run("vm-"+name, func(t *testing.T) {
			other := vm.DeepCopy()
			mutate(other)
			if err := allowLegacyVM(pod.Namespace, owner, other); err == nil {
				t.Fatal("unverified VM")
			}
		})
	}
}
