package controllers

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"github.com/cert-manager/cert-manager/pkg/util/pki"
	"math/big"
	"testing"
	"time"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	core "k8s.io/api/core/v1"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"k8s.io/apimachinery/pkg/runtime"
	"k8s.io/apimachinery/pkg/types"
	"sigs.k8s.io/controller-runtime/pkg/client/fake"
)

func TestPrivateIssuerUsesVMNamespaceAndOriginalAuthority(t *testing.T) {
	ctx := context.Background()
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	ca := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "site"}, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
	der, err := x509.CreateCertificate(rand.Reader, ca, ca, &caKey.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	ns := "private-neon"
	site := NamespacedTLSIssuer{Namespace: ns, Issuer: "local-ca", IssuerUID: "original-issuer", ClusterDomain: "cluster.local", CAPEM: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))}
	data, err := json.Marshal([]NamespacedTLSIssuer{site})
	if err != nil {
		t.Fatal(err)
	}
	sites, err := ParseNamespacedTLSIssuers(string(data))
	if err != nil {
		t.Fatal(err)
	}
	vm := &vmv1.VirtualMachine{ObjectMeta: metav1.ObjectMeta{Namespace: ns, Name: "cp-0123456789abcdef", UID: "original-vm"}}
	vm.Spec.DSGABootstrap = &vmv1.DSGABootstrap{}
	vm.Spec.TLS = &vmv1.TLSProvisioning{CertificateIssuer: site.Issuer, ServerName: vm.Name + "-prewarm-private." + ns + ".svc.cluster.local", ExpireAfter: metav1.Duration{Duration: time.Hour}, RenewBefore: metav1.Duration{Duration: time.Minute}}
	vm.Status.TLSSecretName = "vm-tls"
	issuer := &certv1.Issuer{ObjectMeta: metav1.ObjectMeta{Name: site.Issuer, Namespace: ns, UID: site.IssuerUID}}
	issuer.Spec.CA = &certv1.CAIssuer{SecretName: "private-root"}
	s := runtime.NewScheme()
	for _, install := range []func(*runtime.Scheme) error{vmv1.AddToScheme, core.AddToScheme, certv1.AddToScheme} {
		if err := install(s); err != nil {
			t.Fatal(err)
		}
	}
	client := fake.NewClientBuilder().WithScheme(s).WithObjects(issuer, vm).Build()
	r := &VMReconciler{Client: client, APIReader: client, Scheme: s, Config: &ReconcilerConfig{NamespacedTLSIssuers: sites}}
	pending, err := r.reconcileCertificateSecret(ctx, vm)
	if err != nil || pending != nil {
		t.Fatalf("first issue must wait for a verified certificate: %v", err)
	}
	var req certv1.CertificateRequest
	if err = client.Get(ctx, types.NamespacedName{Name: vm.Name, Namespace: ns}, &req); err != nil {
		t.Fatal(err)
	}
	if req.Spec.IssuerRef != site.issuerRef() || len(req.Spec.Usages) != 2 || req.Spec.Usages[1] != certv1.UsageServerAuth || !metav1.IsControlledBy(&req, vm) {
		t.Fatal("wrong original certificate request")
	}
	block, _ := pem.Decode(req.Spec.Request)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		t.Fatal(err)
	}
	if len(vm.Spec.TLS.ServerName) <= 64 || csr.Subject.CommonName != "" || len(csr.DNSNames) != 1 || csr.DNSNames[0] != vm.Spec.TLS.ServerName || csr.CheckSignature() != nil {
		t.Fatal("invalid private service CSR")
	}
	ku, eku, err := pki.KeyUsagesForCertificateOrCertificateRequest(req.Spec.Usages, req.Spec.IsCA)
	if err != nil || ku != x509.KeyUsageDigitalSignature || len(eku) != 1 || eku[0] != x509.ExtKeyUsageServerAuth {
		t.Fatal("wrong request usages")
	}
	var keyOK, extOK bool
	for _, ext := range csr.Extensions {
		switch ext.Id.String() {
		case "2.5.29.15":
			got, err := pki.UnmarshalKeyUsage(ext.Value)
			keyOK = err == nil && got == ku
		case "2.5.29.37":
			got, unknown, err := pki.UnmarshalExtKeyUsage(ext.Value)
			extOK = err == nil && len(unknown) == 0 && len(got) == 1 && got[0] == eku[0]
		}
	}
	if !keyOK || !extOK {
		t.Fatal("CSR usages differ from CertificateRequest")
	}
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), DNSNames: csr.DNSNames, NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour), ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, KeyUsage: x509.KeyUsageDigitalSignature}
	raw, err := x509.CreateCertificate(rand.Reader, leaf, ca, csr.PublicKey, caKey)
	if err != nil {
		t.Fatal(err)
	}
	var tmp core.Secret
	if err = client.Get(ctx, types.NamespacedName{Name: "vm-tls-tmp", Namespace: ns}, &tmp); err != nil {
		t.Fatal(err)
	}
	bound := sites[ns]
	key := tmp.Data[core.TLSPrivateKeyKey]
	cert := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: raw})
	if err = bound.checkPair(vm, cert, key); err != nil {
		t.Fatal(err)
	}
	// While the next CSR is pending, only a usable, still-bound old pair
	// can keep this VM ready. Keep the expiry far from wall-clock boundaries.
	renewing := vm.DeepCopy()
	renewing.Spec.TLS.ExpireAfter.Duration = 3 * time.Hour
	renewing.Spec.TLS.RenewBefore.Duration = 2 * time.Hour
	previous := &core.Secret{
		ObjectMeta: metav1.ObjectMeta{Name: vm.Status.TLSSecretName, Namespace: ns, OwnerReferences: tmp.OwnerReferences},
		Type:       core.SecretTypeTLS,
		Data:       map[string][]byte{core.TLSCertKey: cert, core.TLSPrivateKeyKey: key},
	}
	if err = client.Create(ctx, previous); err != nil {
		t.Fatal(err)
	}
	active, err := r.reconcileCertificateSecret(ctx, renewing)
	if err != nil || active == nil || active.Name != previous.Name {
		t.Fatalf("valid old pair not retained during renewal: %v", err)
	}
	previous.Data[core.TLSPrivateKeyKey] = []byte("not a key")
	if err = client.Update(ctx, previous); err != nil {
		t.Fatal(err)
	}
	if invalid, err := r.reconcileCertificateSecret(ctx, renewing); err == nil || invalid != nil {
		t.Fatal("renewal accepted an invalid old pair")
	}

	foreignVM := vm.DeepCopy()
	foreignVM.Spec.TLS.ServerName = "other." + ns + ".svc"
	if _, err = r.privateTLSIssuer(ctx, foreignVM); err == nil || bound.checkPair(foreignVM, cert, key) == nil {
		t.Fatal("foreign SAN accepted")
	}
	bad := site
	bad.IssuerUID = "replaced"
	r.Config.NamespacedTLSIssuers = map[string]NamespacedTLSIssuer{ns: bad}
	if _, err = r.privateTLSIssuer(ctx, vm); err == nil {
		t.Fatal("different issuer UID accepted")
	}
	r.Config.NamespacedTLSIssuers = nil
	if b, err := r.privateTLSIssuer(ctx, vm); err != nil || b != nil {
		t.Fatal("unconfigured namespace changed")
	}
	reserved := vm.DeepCopy()
	reserved.Spec.Guest.Ports = []vmv1.Port{{Name: resourceguard.RuntimePrewarmPortName, Port: 18443, Protocol: vmv1.ProtocolTCP}}
	reserved.Status.TLSSecretName = "no-private-issuer"
	if fallback, err := r.reconcileCertificateSecret(ctx, reserved); err != errPrivateTLS || fallback != nil {
		t.Fatal("managed prewarm endpoint fell back to an unpinned signer")
	}
	unscoped, err := certReqSpec(nil, vm, caKey)
	if err != nil || unscoped.Spec.IssuerRef.Kind != "ClusterIssuer" {
		t.Fatal("existing ClusterIssuer path changed")
	}
}
