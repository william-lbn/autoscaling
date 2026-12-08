package main

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"testing"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/stretchr/testify/require"
)

func TestFixedRuntimeAcceptsOnlySealedPrivatePrewarmTLS(t *testing.T) {
	ca := func(serial int64) string {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		template := x509.Certificate{SerialNumber: big.NewInt(serial), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, &template, &template, pub, key)
		require.NoError(t, err)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	trust := &resourceguard.RuntimePrewarmTrust{ProtocolVersion: 1, Port: 18443, Namespace: "compute",
		ClusterDomain: "site.internal", CertificateIssuer: "managed-compute",
		GatewayCAPEM: ca(1), PageserverCAPEM: ca(2)}
	document := resourceguard.RuntimeDocument{ProtocolVersion: 3, ComputeStartup: &resourceguard.RuntimeComputeStartup{
		ProtocolVersion: 1, WorkloadName: "original", PrivatePrewarm: trust,
	}}
	raw, err := json.Marshal(document)
	require.NoError(t, err)
	tls := vmv1.TLSProvisioning{ServerName: "original-prewarm-private.compute.svc.site.internal",
		MountPath: resourceguard.FixedManagementTLSPath, CertificateIssuer: "managed-compute"}
	require.NoError(t, validateFixedPrewarmTLS(raw, &tls))
	require.Error(t, validateFixedPrewarmTLS(nil, &tls))
	document.ProtocolVersion = 2
	legacy, err := json.Marshal(document)
	require.NoError(t, err)
	require.Error(t, validateFixedPrewarmTLS(legacy, &tls))
	for _, change := range []func(*vmv1.TLSProvisioning){
		func(c *vmv1.TLSProvisioning) { c.ServerName = "different-prewarm-private.compute.svc.site.internal" },
		func(c *vmv1.TLSProvisioning) { c.MountPath = "/tmp/guest-keys" },
		func(c *vmv1.TLSProvisioning) { c.CertificateIssuer = "different-issuer" },
	} {
		changed := tls
		change(&changed)
		require.Error(t, validateFixedPrewarmTLS(raw, &changed))
	}
}
