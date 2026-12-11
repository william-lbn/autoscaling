package agent

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/client-go/kubernetes/fake"
)

func TestDSGATenantSiteBindsOriginalRunner(t *testing.T) {
	key := base64.RawURLEncoding.EncodeToString(bytes.Repeat([]byte{7}, 32))
	site := DSGATenantSite{RunnerServiceAccount: "guest", RunnerServiceAccountUID: "private-original", GatewayService: "b5-gateway", ManagementCAFile: "/trust/b5.crt", PrewarmOwnerPublicKey: key, RuntimeSelectionNamespace: "neon-control-b5-runtime"}
	config := &DSGAConfig{GatewayURL: "https://shared.invalid", ManagementCAFile: "/trust/shared.crt", ProjectedTokenFile: "/run/platform/token", ResourceReadSocketPath: "/run/observer/control", LegacySiteNamespace: "neon-product", TenantSites: map[string]DSGATenantSite{"neon-b5-private": site}}
	if err := config.validateTenantSites(); err != nil {
		t.Fatal(err)
	}
	pod := &core.Pod{ObjectMeta: metav1.ObjectMeta{Namespace: "neon-b5-private"}, Spec: core.PodSpec{ServiceAccountName: "guest"}}
	sa := &core.ServiceAccount{ObjectMeta: metav1.ObjectMeta{Name: "guest", Namespace: pod.Namespace, UID: "private-original"}}
	client := fake.NewSimpleClientset(sa)
	got, err := config.configForRunner(context.Background(), client.CoreV1(), pod)
	if err != nil || got.GatewayURL != "https://b5-gateway.neon-b5-private.svc:8444" || got.ManagementCAFile != site.ManagementCAFile || got.PrewarmOwnerPublicKey != key || got.RuntimeSelectionNamespace != site.RuntimeSelectionNamespace || got.ProjectedTokenFile != config.ProjectedTokenFile || got == config {
		t.Fatalf("invalid original private route: %v", err)
	}
	for _, input := range []struct{ namespace, account string }{{pod.Namespace, "foreign"}, {"unlisted", "guest"}} {
		copy := pod.DeepCopy()
		copy.Namespace = input.namespace
		copy.Spec.ServiceAccountName = input.account
		if _, err := config.configForRunner(context.Background(), client.CoreV1(), copy); err == nil {
			t.Fatal("unbound runner accepted")
		}
	}
	recreated := sa.DeepCopy()
	recreated.UID = "new"
	if _, err := config.configForRunner(context.Background(), fake.NewSimpleClientset(recreated).CoreV1(), pod); err == nil {
		t.Fatal("recreated service account accepted")
	}
	legacy := pod.DeepCopy()
	legacy.Namespace = "neon-product"
	if got, err := config.configForRunner(context.Background(), client.CoreV1(), legacy); err != nil || got != config {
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
