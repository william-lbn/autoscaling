package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestDSGATenantSiteBindsOriginalRunner(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	site := DSGATenantSite{NamespaceUID: "private-original", GatewayService: "b5-gateway", ManagementCAFile: "/trust/b5.crt", PrewarmOwnerPublicKey: key, RuntimeSelectionNamespace: "neon-control-b5-runtime"}
	config := &DSGAConfig{GatewayURL: "https://shared.invalid", ManagementCAFile: "/trust/shared.crt", ProjectedTokenFile: "/run/platform/token", ResourceReadSocketPath: "/run/observer/control", LegacySiteNamespace: "neon-product", TenantSites: map[string]DSGATenantSite{"neon-b5-private": site}}
	if err := config.validateTenantSites(); err != nil {
		t.Fatal(err)
	}
	inc := "1234567890abcdef1234567890abcdef"
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Name: "cp-0123456789abcdef", Namespace: "neon-b5-private", UID: "original-vm", Annotations: map[string]string{control.ModeAnnotation: "1:" + inc}}}
	vm.Spec.ServiceAccountName = vm.Name + "-runner-" + inc
	pod := &core.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: vm.Namespace}, Spec: core.PodSpec{ServiceAccountName: vm.Spec.ServiceAccountName}}
	ns := &core.Namespace{ObjectMeta: metav1.ObjectMeta{Name: pod.Namespace, UID: site.NamespaceUID}}
	yes := true
	sa := &core.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: vm.Spec.ServiceAccountName, Namespace: pod.Namespace, UID: "runner", OwnerReferences: []metav1.OwnerReference{{Kind: "VirtualMachine", APIVersion: vmv1.SchemeGroupVersion.String(), Name: vm.Name, UID: vm.UID, Controller: &yes}}}}
	client := fake.NewSimpleClientset(ns, sa)
	got, err := config.configForRunner(context.Background(), client.CoreV1(), vm, pod)
	if err != nil || got.GatewayURL != "https://b5-gateway.neon-b5-private.svc:8444" || got.ManagementCAFile != site.ManagementCAFile || got.PrewarmOwnerPublicKey != key || got.RuntimeSelectionNamespace != site.RuntimeSelectionNamespace || got.ProjectedTokenFile != config.ProjectedTokenFile || got == config {
		t.Fatalf("invalid original private route: %v", err)
	}
	for _, input := range []struct{ namespace, account string }{{pod.Namespace, "foreign"}, {"unlisted", "guest"}} {
		copy := pod.DeepCopy()
		copy.Namespace = input.namespace
		copy.Spec.ServiceAccountName = input.account
		if _, err := config.configForRunner(context.Background(), client.CoreV1(), vm, copy); err == nil {
			t.Fatal("unbound runner accepted")
		}
	}
	foreign := sa.DeepCopy()
	foreign.OwnerReferences[0].UID = "different-vm"
	if _, err := config.configForRunner(context.Background(), fake.NewSimpleClientset(ns, foreign).CoreV1(), vm, pod); err == nil {
		t.Fatal("foreign runner owner accepted")
	}
	recreated := ns.DeepCopy()
	recreated.UID = "recreated"
	if _, err := config.configForRunner(context.Background(), fake.NewSimpleClientset(recreated, sa).CoreV1(), vm, pod); err == nil {
		t.Fatal("recreated namespace accepted")
	}
	birth := vm.DeepCopy()
	birth.Spec.ServiceAccountName = vm.Name + "-runner"
	birthPod := pod.DeepCopy()
	birthPod.Spec.ServiceAccountName = birth.Spec.ServiceAccountName
	birthAccount := sa.DeepCopy()
	birthAccount.Name = birth.Spec.ServiceAccountName
	if _, err := config.configForRunner(context.Background(), fake.NewSimpleClientset(ns, birthAccount).CoreV1(), birth, birthPod); err != nil {
		t.Fatal("original birth runner rejected", err)
	}
	legacy := pod.DeepCopy()
	legacy.Namespace = "neon-product"
	legacyVM := vm.DeepCopy()
	legacyVM.Namespace = legacy.Namespace
	if got, err := config.configForRunner(context.Background(), client.CoreV1(), legacyVM, legacy); err != nil || got != config {
		t.Fatal("legacy namespace lost original route")
	}
	if (&DSGAConfig{}).validateTenantSites() != nil {
		t.Fatal("default configuration changed")
	}
	config.TenantSites["other-namespace"] = site
	if config.validateTenantSites() == nil {
		t.Fatal("signer/selection reused by another site")
	}
}
