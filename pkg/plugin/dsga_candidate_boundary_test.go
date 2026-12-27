package plugin

import (
	"context"
	"reflect"
	"testing"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostscheduler"
)

// A zero Service has no domains. HasNode cannot reach API clients. These
// checks exercise the split between scheduling and observing a bound Pod,
// without creating an API server, simulating a ledger, or granting capacity.
func TestCandidateDomainBoundary(t *testing.T) {
	ctx := context.Background()
	yes := true
	ref := metav1.OwnerReference{APIVersion: vmv1.SchemeGroupVersion.String(), Kind: "VirtualMachine", Name: "vm", UID: "vm-uid", Controller: &yes}
	managed := &core.Pod{
		ObjectMeta: metav1.ObjectMeta{Name: "runner", Namespace: "test", UID: "runner-uid", ResourceVersion: "7", OwnerReferences: []metav1.OwnerReference{ref}},
		Spec: core.PodSpec{
			SchedulerName: "scheduler",
			Containers:    []core.Container{{Name: "neonvm-runner", Command: []string{"runner", "-dsga-resource", "test"}}},
		},
	}
	const node = "test-candidate"
	run := func(t *testing.T, state *PluginState) {
		t.Run("reject-managed", func(t *testing.T) {
			if err := state.requireCandidateHost(ctx, managed.DeepCopy(), node); err != errManagedDomain {
				t.Fatalf("managed candidate result %v", err)
			}
		})
		t.Run("reject-assumed", func(t *testing.T) {
			pod := managed.DeepCopy()
			pod.Spec.NodeName = node
			if err := state.requireCandidateHost(ctx, pod, node); err != errManagedDomain {
				t.Fatalf("assumed candidate result %v", err)
			}
		})
		t.Run("reject-unknown-owner-source", func(t *testing.T) {
			pod := managed.DeepCopy()
			pod.Spec.Containers[0].Command = []string{"runner"}
			if err := state.requireCandidateHost(ctx, pod, node); err != errUnverifiedRunner {
				t.Fatalf("unverified candidate result %v", err)
			}
		})
		t.Run("preserve-ordinary", func(t *testing.T) {
			pod := &core.Pod{ObjectMeta: metav1.ObjectMeta{Name: "ordinary", Namespace: "test", UID: "ordinary-uid", ResourceVersion: "8"}}
			if err := state.requireCandidateHost(ctx, pod, node); err != nil {
				t.Fatal(err)
			}
		})
		observe := func(t *testing.T, phase core.PodPhase) {
			pod := managed.DeepCopy()
			pod.Spec.NodeName = node
			pod.Status.Phase = phase
			before := pod.DeepCopy()
			canonical, allocation, err := state.observeHostEvent(ctx, pod)
			if err != nil || allocation != nil || canonical != pod || !reflect.DeepEqual(pod, before) {
				t.Fatal("bound observation changed identity or returned a new grant")
			}
		}
		t.Run("observe-running", func(t *testing.T) { observe(t, core.PodRunning) })
		t.Run("observe-terminal", func(t *testing.T) { observe(t, core.PodFailed) })
	}
	t.Run("no-service", func(t *testing.T) { run(t, &PluginState{}) })
	t.Run("missing-domain", func(t *testing.T) { run(t, &PluginState{host: new(hostscheduler.Service)}) })
}
