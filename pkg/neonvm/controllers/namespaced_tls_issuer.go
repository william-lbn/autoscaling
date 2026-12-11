package controllers

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"io"
	"strings"
	"time"

	certv1 "github.com/cert-manager/cert-manager/pkg/apis/certmanager/v1"
	cmmeta "github.com/cert-manager/cert-manager/pkg/apis/meta/v1"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"k8s.io/apimachinery/pkg/types"
	"k8s.io/apimachinery/pkg/util/validation"
)

var errPrivateTLS = errors.New("private NeonVM certificate issuer or original identity does not match")

// NamespacedTLSIssuer is supplied by the controller operator. Its Issuer UID
// pins the namespace lifetime without accepting a tenant's choice of signer.
type NamespacedTLSIssuer struct {
	Namespace     string    `json:"namespace"`
	Issuer        string    `json:"issuer"`
	IssuerUID     types.UID `json:"issuerUID"`
	ClusterDomain string    `json:"clusterDomain"`
	CAPEM         string    `json:"caPEM"`
	roots         *x509.CertPool
}

func ParseNamespacedTLSIssuers(text string) (map[string]NamespacedTLSIssuer, error) {
	if text == "" {
		return nil, nil
	}
	if len(text) > 1<<20 {
		return nil, errPrivateTLS
	}
	d := json.NewDecoder(strings.NewReader(text))
	d.DisallowUnknownFields()
	var sites []NamespacedTLSIssuer
	if d.Decode(&sites) != nil || d.Decode(new(interface{})) != io.EOF || len(sites) == 0 || len(sites) > 64 {
		return nil, errPrivateTLS
	}
	out := make(map[string]NamespacedTLSIssuer, len(sites))
	for _, s := range sites {
		_, duplicate := out[s.Namespace]
		if duplicate || len(validation.IsDNS1123Label(s.Namespace)) != 0 || len(validation.IsDNS1123Subdomain(s.Issuer)) != 0 || s.IssuerUID == "" || len(validation.IsDNS1123Subdomain(s.ClusterDomain)) != 0 {
			return nil, errPrivateTLS
		}
		block, tail := pem.Decode([]byte(s.CAPEM))
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 || len(bytes.TrimSpace(tail)) != 0 {
			return nil, errPrivateTLS
		}
		ca, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !ca.IsCA || ca.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, errPrivateTLS
		}
		s.roots = x509.NewCertPool()
		s.roots.AddCert(ca)
		out[s.Namespace] = s
	}
	return out, nil
}
func (s NamespacedTLSIssuer) issuerRef() cmmeta.ObjectReference {
	return cmmeta.ObjectReference{Name: s.Issuer, Kind: "Issuer", Group: "cert-manager.io"}
}
func (r *VMReconciler) hasPrivateTLSIssuer(namespace string) bool {
	if r.Config == nil {
		return false
	}
	_, ok := r.Config.NamespacedTLSIssuers[namespace]
	return ok
}
func (r *VMReconciler) privateTLSIssuer(ctx context.Context, vm *vmv1.VirtualMachine) (*NamespacedTLSIssuer, error) {
	if !r.hasPrivateTLSIssuer(vm.Namespace) {
		return nil, nil
	}
	site := r.Config.NamespacedTLSIssuers[vm.Namespace]
	name := vm.Name + "-prewarm-private." + vm.Namespace + ".svc." + site.ClusterDomain
	if vm.UID == "" || vm.Spec.DSGABootstrap == nil || vm.Spec.TLS == nil || vm.Spec.TLS.CertificateIssuer != site.Issuer || vm.Spec.TLS.ServerName != name || r.APIReader == nil {
		return nil, errPrivateTLS
	}
	var issuer certv1.Issuer
	read, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	if err := r.APIReader.Get(read, types.NamespacedName{Namespace: vm.Namespace, Name: site.Issuer}, &issuer); err != nil {
		return nil, err
	}
	if issuer.UID != site.IssuerUID || issuer.DeletionTimestamp != nil || issuer.Spec.CA == nil {
		return nil, errPrivateTLS
	}
	return &site, nil
}
func (s NamespacedTLSIssuer) checkPair(vm *vmv1.VirtualMachine, chain, key []byte) error {
	pair, err := tls.X509KeyPair(chain, key)
	if err != nil || len(pair.Certificate) == 0 {
		return errPrivateTLS
	}
	leaf, err := x509.ParseCertificate(pair.Certificate[0])
	if err != nil || leaf.IsCA || len(leaf.DNSNames) != 1 || leaf.DNSNames[0] != vm.Spec.TLS.ServerName || len(leaf.IPAddresses)+len(leaf.EmailAddresses)+len(leaf.URIs) != 0 || len(leaf.ExtKeyUsage) != 1 || leaf.ExtKeyUsage[0] != x509.ExtKeyUsageServerAuth {
		return errPrivateTLS
	}
	intermediates := x509.NewCertPool()
	for _, raw := range pair.Certificate[1:] {
		cert, err := x509.ParseCertificate(raw)
		if err != nil {
			return errPrivateTLS
		}
		intermediates.AddCert(cert)
	}
	_, err = leaf.Verify(x509.VerifyOptions{Roots: s.roots, Intermediates: intermediates, DNSName: vm.Spec.TLS.ServerName, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}
