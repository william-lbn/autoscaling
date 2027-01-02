package main

import (
	"encoding/json"
	"sync"
	"testing"

	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func commitmentReaderInputs(t *testing.T) (*core.Node, journal.Binding, string) {
	t.Helper()
	id := cpuFixtureIdentity()
	return originalCPUNodeFixture(t, id), journal.Binding{
		Namespace: "ns", Name: "vm", VMUID: types.UID(id.VMUID), Incarnation: id.Incarnation,
	}, id.RunnerPodUID
}

func TestCommitmentReaderFreshNode(t *testing.T) {
	n, vm, pod := commitmentReaderInputs(t)
	var r cpuCommitmentReader
	for _, rv := range []string{"1", "2"} {
		n.ResourceVersion = rv
		got, err := r.host.Inspect(n, vm, "runner", pod, 2000, 2000)
		if err != nil || got.NodeResourceVersion != rv || got.CommittedMillicores != 2000 {
			t.Fatal(got, err)
		}
	}
	for _, change := range []func(*core.Node){
		func(n *core.Node) { n.Finalizers = nil },
		func(n *core.Node) { delete(n.Annotations, hostguard.OriginAnnotation) },
		func(n *core.Node) { n.UID = "replacement" },
		func(n *core.Node) { n.Name = "replacement" },
		func(n *core.Node) { n.ResourceVersion = "" },
		func(n *core.Node) { now := metav1.Now(); n.DeletionTimestamp = &now },
		func(n *core.Node) { n.Status.Allocatable[core.ResourceCPU] = resource.MustParse("1") },
		func(n *core.Node) { n.Status.Allocatable[core.ResourceMemory] = resource.MustParse("1Mi") },
	} {
		bad := n.DeepCopy()
		change(bad)
		if _, err := r.host.Inspect(bad, vm, "runner", pod, 2000, 2000); err == nil {
			t.Fatal("accepted stale authority")
		}
	}
}

func TestCommitmentReaderChangedBytes(t *testing.T) {
	n, vm, pod := commitmentReaderInputs(t)
	var r cpuCommitmentReader
	raw := n.Annotations[hostguard.LedgerAnnotation]
	var m hostguard.Model
	if err := json.Unmarshal([]byte(raw), &m); err != nil {
		t.Fatal(err)
	}
	m.Sequence++
	newRaw, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	for _, v := range []string{raw, string(newRaw)} {
		n.Annotations[hostguard.LedgerAnnotation] = v
		a, e := r.host.Inspect(n, vm, "runner", pod, 2000, 2000)
		b, other := hostguard.InspectCPUCommitment(n, vm, "runner", pod, 2000, 2000)
		if e != nil || other != nil || a != b || (v != raw && a.LedgerSequence != uint64(m.Sequence)) {
			t.Fatal(a, b, e, other)
		}
		for _, malformed := range []string{"", v + "{}", v[:len(v)-1]} {
			n.Annotations[hostguard.LedgerAnnotation] = malformed
			if _, err := r.host.Inspect(n, vm, "runner", pod, 2000, 2000); err == nil {
				t.Fatal("corrupt ledger accepted")
			}
		}
	}
}

func TestCommitmentReaderOwnerAndPlacement(t *testing.T) {
	n, vm, pod := commitmentReaderInputs(t)
	var r cpuCommitmentReader
	if _, err := r.host.Inspect(n, vm, "runner", pod, 2000, 2000); err != nil {
		t.Fatal(err)
	}
	other := vm
	other.Incarnation = "replacement"
	_, a := r.host.Inspect(n, other, "runner", pod, 2000, 2000)
	_, b := r.host.Inspect(n, vm, "runner", "replacement", 2000, 2000)
	_, c := r.host.Inspect(n, vm, "replacement", pod, 2000, 2000)
	_, d := r.host.Inspect(n, vm, "runner", pod, 2000, 2001)
	if a == nil || b == nil || c == nil || d == nil {
		t.Fatal("accepted different placement or commitment")
	}
}

func TestCommitmentReaderConcurrent(t *testing.T) {
	n, vm, pod := commitmentReaderInputs(t)
	var r cpuCommitmentReader
	var group sync.WaitGroup
	for _, rv := range []string{"1", "2", "3", "4"} {
		group.Add(1)
		go func(v string) {
			defer group.Done()
			node := n.DeepCopy()
			node.ResourceVersion = v
			for i := 0; i < 5; i++ {
				got, err := r.host.Inspect(node, vm, "runner", pod, 2000, 2000)
				if err != nil || got.NodeResourceVersion != v {
					t.Errorf("wrong version %v %v", got, err)
					return
				}
			}
		}(rv)
	}
	group.Wait()
}

func TestCommitmentReaderBoundedInput(t *testing.T) {
	n, vm, pod := commitmentReaderInputs(t)
	var r cpuCommitmentReader
	if _, err := r.host.Inspect(n, vm, "runner", pod, 2000, 2000); err != nil {
		t.Fatal(err)
	}
	n.Annotations[hostguard.LedgerAnnotation] += string(make([]byte, hostguard.MaxRawBytes))
	if _, err := r.host.Inspect(n, vm, "runner", pod, 2000, 2000); err == nil {
		t.Fatal("oversize ledger")
	}
}
