//go:build linux

package bootstrap

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"strings"
	"testing"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/util/gzip64"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

func prewarmFixtureCA(t *testing.T, serial int64) string {
	t.Helper()
	public, private, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	cert := x509.Certificate{SerialNumber: big.NewInt(serial), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, &cert, &cert, public, private)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
}

func TestRuntimePrivatePrewarmRequiresOriginalVMAndPublicOnlyTrust(t *testing.T) {
	vm, secret := runtimeTemplatesProducerFixture(t, "prewarm-startup-secret")
	var source resourceguard.SourceConfig
	require.NoError(t, json.Unmarshal(secret.Data[resourceguard.ResourceSecretKey], &source))
	source.Config.ExecutionModel = resourceguard.TrustedControllerExecutionModel
	secret.Data[resourceguard.ResourceSecretKey], _ = json.Marshal(source)
	secret.Data[resourceguard.ComputeStartupSecretKey] = []byte(`{"protocol_version":1,"identity_source":"runtime-v1"}`)
	var native map[string]any
	require.NoError(t, json.Unmarshal(secret.Data["config.json"], &native))
	control := native["compute_ctl_config"].(map[string]any)
	control["jwks"].(map[string]any)["keys"].([]any)[0].(map[string]any)["kid"] = "original-control-key"
	trust := resourceguard.RuntimePrewarmTrust{ProtocolVersion: 1, Port: 18443, Namespace: vm.Namespace,
		ClusterDomain: "site.internal", CertificateIssuer: "private-compute", GatewayCAPEM: prewarmFixtureCA(t, 1), PageserverCAPEM: prewarmFixtureCA(t, 2)}
	control["private_prewarm_tls"] = trust
	secret.Data["config.json"], _ = json.Marshal(native)
	server, err := trust.ServerName(vm.Name)
	require.NoError(t, err)
	vm.Spec.TLS = &vmv1.TLSProvisioning{MountPath: resourceguard.FixedManagementTLSPath, CertificateIssuer: trust.CertificateIssuer,
		ServerName: server, ExpireAfter: metav1.Duration{Duration: 72 * time.Hour}, RenewBefore: metav1.Duration{Duration: 24 * time.Hour}}
	vm.Spec.Guest.Ports = append(vm.Spec.Guest.Ports, vmv1.Port{Name: resourceguard.RuntimePrewarmPortName, Port: int(trust.Port), Protocol: vmv1.ProtocolTCP})

	document, err := Runtime(vm, secret)
	require.NoError(t, err)
	require.Equal(t, &trust, document.ComputeStartup.PrivatePrewarm)
	raw, err := json.Marshal(document)
	require.NoError(t, err)
	assets, err := DecodeRuntimeAssets(&vm.Spec, gzip64.Encode(raw))
	require.NoError(t, err)
	require.JSONEq(t, `{"protocol_version":1,"port":18443}`, string(assets[resourceguard.RuntimePrewarmListenerAssetName]))
	require.Equal(t, trust.GatewayCAPEM, string(assets[resourceguard.RuntimePrewarmGatewayCAAssetName]))
	require.Equal(t, trust.PageserverCAPEM, string(assets[resourceguard.RuntimePrewarmPageserverCAAssetName]))
	for _, name := range []string{resourceguard.RuntimePrewarmListenerAssetName, resourceguard.RuntimePrewarmGatewayCAAssetName, resourceguard.RuntimePrewarmPageserverCAAssetName} {
		physical, err := resourceguard.RuntimeISOAssetName(name)
		require.NoError(t, err)
		require.LessOrEqual(t, len(physical), 28)
	}
	require.NotContains(t, string(assets[resourceguard.RuntimeComputePublicAssetName]), "gateway_ca_pem")

	foreign := vm.DeepCopy()
	foreign.Spec.TLS.ServerName = "another.compute.svc.site.internal"
	_, err = Runtime(foreign, secret)
	require.Error(t, err)
	_, err = DecodeRuntimeAssets(&foreign.Spec, gzip64.Encode(raw))
	require.Error(t, err)
	for _, test := range []struct {
		name   string
		change func(*resourceguard.RuntimePrewarmTrust)
	}{
		{"same CA", func(p *resourceguard.RuntimePrewarmTrust) { p.GatewayCAPEM = p.PageserverCAPEM }},
		{"private material", func(p *resourceguard.RuntimePrewarmTrust) {
			p.GatewayCAPEM = p.GatewayCAPEM + string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: []byte("test")}))
		}},
		{"same port with different name", func(p *resourceguard.RuntimePrewarmTrust) { p.Port++ }},
		{"other namespace", func(p *resourceguard.RuntimePrewarmTrust) { p.Namespace = "foreign" }},
	} {
		t.Run(test.name, func(t *testing.T) {
			changed := secret.DeepCopy()
			next := trust
			test.change(&next)
			control["private_prewarm_tls"] = next
			changed.Data["config.json"], _ = json.Marshal(native)
			_, err := Runtime(vm, changed)
			require.Error(t, err)
			require.False(t, strings.Contains(err.Error(), next.GatewayCAPEM))
		})
	}
}
