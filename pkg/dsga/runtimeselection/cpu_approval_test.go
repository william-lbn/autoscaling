package runtimeselection

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/types"
)

func approvalDocuments(t *testing.T) (journal.Binding, *core.ConfigMap, *core.ConfigMap, CPUApproval) {
	t.Helper()
	s := cpuIntentInput()
	b := journal.Binding{Namespace: s.Namespace, Name: s.Name, VMUID: types.UID(s.Instance.VMUID), Incarnation: s.Incarnation}
	a := CPUApproval{Version: 1, SelectionUID: "selection", SelectionGeneration: s.Generation, SelectionSHA256: s.Digest(),
		Instance: s.Instance, Accepted: *cpuIntentInput().CPU, LedgerOrigin: strings.Repeat("c", 32),
		Runner: runnercpu.Identity{VMUID: s.Instance.VMUID, ComputeInstanceID: s.Instance.ComputeInstanceID,
			Incarnation: s.Incarnation, NodeUID: "node", RunnerPodUID: "pod", RunnerBootID: strings.Repeat("d", 32)}}
	raw, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	cm := &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: Name(s.Instance.VMUID), UID: types.UID(a.SelectionUID),
		Namespace: "platform", ResourceVersion: "11", Labels: map[string]string{LabelKey: LabelValue},
		Annotations: map[string]string{CPUApprovalUID: "approval"}}, Data: map[string]string{DataKey: string(raw)}}
	frozen := true
	raw, err = json.Marshal(a)
	if err != nil {
		t.Fatal(err)
	}
	proof := &core.ConfigMap{ObjectMeta: metav1.ObjectMeta{Name: CPUApprovalName(a.SelectionUID, s.Generation),
		Namespace: cm.Namespace, ResourceVersion: "10", UID: "approval", OwnerReferences: []metav1.OwnerReference{
			{APIVersion: "v1", Kind: "ConfigMap", Name: cm.Name, UID: cm.UID}}},
		Immutable: &frozen, Data: map[string]string{CPUApprovalKey: string(raw)}}
	return b, cm, proof, a
}

func TestCPUApprovalBindsIndependentOperation(t *testing.T) {
	b, s, p, a := approvalDocuments(t)
	for _, seconds := range []int64{99, 100, 199, 200} {
		got, err := decodeCPUApproval(time.Unix(seconds, 0), s, p, b, s.Namespace, string(s.UID), a.SelectionSHA256)
		if seconds < 100 || seconds >= 200 {
			if err == nil || got.Active {
				t.Fatal("approval outside the original time interval")
			}
			continue
		}
		if err != nil || !got.Active || got.Intent.EndpointVersion != a.Accepted.EndpointVersion || got.Runner != a.Runner ||
			got.LedgerOrigin != a.LedgerOrigin || got.Instance != a.Instance {
			t.Fatalf("lost original authority: %v", err)
		}
	}
}

func TestCPUApprovalRejectsUnlinkedOrReplacedProof(t *testing.T) {
	for i, edit := range []func(*core.ConfigMap, *core.ConfigMap){
		func(s, p *core.ConfigMap) { s.UID = "changed" },
		func(s, p *core.ConfigMap) { delete(s.Annotations, CPUApprovalUID) },
		func(s, p *core.ConfigMap) { p.Namespace = "compute" },
		func(s, p *core.ConfigMap) { p.UID = "replaced" },
		func(s, p *core.ConfigMap) { p.Name = CPUApprovalName(string(s.UID), 8) },
		func(s, p *core.ConfigMap) { p.Immutable = nil },
		func(s, p *core.ConfigMap) { *p.Immutable = false },
		func(s, p *core.ConfigMap) { p.DeletionTimestamp = &metav1.Time{} },
		func(s, p *core.ConfigMap) { p.OwnerReferences[0].UID = "replaced" },
		func(s, p *core.ConfigMap) { p.Data["extra"] = "x" },
		func(s, p *core.ConfigMap) {
			p.Data[CPUApprovalKey] = strings.Replace(p.Data[CPUApprovalKey], "{", `{"version":1,`, 1)
		},
		func(s, p *core.ConfigMap) {
			p.Data[CPUApprovalKey] = strings.Replace(p.Data[CPUApprovalKey], `"node_uid"`, `"unknown":false,"node_uid"`, 1)
		},
	} {
		b, s, p, a := approvalDocuments(t)
		edit(s, p)
		fact, err := decodeCPUApproval(time.Unix(150, 0), s, p, b, "platform", a.SelectionUID, a.SelectionSHA256)
		if err == nil || fact.Active {
			t.Fatalf("untrusted record %d", i)
		}
	}
}

func TestCPUApprovalRejectsChangedConsentOrBoot(t *testing.T) {
	for i, edit := range []func(*CPUApproval){
		func(a *CPUApproval) { a.SelectionGeneration++ },
		func(a *CPUApproval) { a.SelectionSHA256 = strings.Repeat("a", 64) },
		func(a *CPUApproval) { a.Instance.PGBootID++ },
		func(a *CPUApproval) { a.Accepted.OperationID = "another" },
		func(a *CPUApproval) { a.Accepted.BranchID = "another" },
		func(a *CPUApproval) { a.Accepted.EndpointVersion++ },
		func(a *CPUApproval) { a.Accepted.AutomaticConfirmed = false },
		func(a *CPUApproval) { a.Accepted.QualifiedMillicores[1] = 500 },
		func(a *CPUApproval) { a.Runner.VMUID = "replacement" },
		func(a *CPUApproval) { a.Runner.ComputeInstanceID = "replacement" },
		func(a *CPUApproval) { a.Runner.Incarnation = strings.Repeat("f", 32) },
		func(a *CPUApproval) { a.LedgerOrigin = "" },
	} {
		_, _, _, a := approvalDocuments(t)
		edit(&a)
		if a.Check(time.Unix(150, 0), "selection", cpuIntentInput()) == nil {
			t.Fatalf("drift %d", i)
		}
	}
}

func TestCPUApprovalRejectsSuspensionEvenWithNewDigest(t *testing.T) {
	_, _, _, a := approvalDocuments(t)
	s := cpuIntentInput()
	s.SuspensionOperation = "suspend"
	a.SelectionSHA256 = s.Digest()
	if a.Check(time.Unix(150, 0), "selection", s) == nil {
		t.Fatal("suspension allowed new CPU target")
	}
	var reader *Reader
	if reader.CPUVerifier(s.Generation, s.Digest()) != nil || (&Reader{}).CPUVerifier(s.Generation, s.Digest()) != nil {
		t.Fatal("verifier before original selection")
	}
}
