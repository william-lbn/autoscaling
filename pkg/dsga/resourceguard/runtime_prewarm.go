package resourceguard

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"k8s.io/apimachinery/pkg/util/validation"
)

const (
	RuntimePrewarmListenerAssetName     = "dsga-prewarm-listener.json"
	RuntimePrewarmGatewayCAAssetName    = "dsga-prewarm-gateway-ca.crt"
	RuntimePrewarmPageserverCAAssetName = "dsga-prewarm-page-ca.crt"
	RuntimePrewarmPortName              = "prewarm-private"
	RuntimePrewarmServiceSuffix         = "-prewarm-private"
)

// The original immutable native config binds public CA bundles and the
// dedicated port. NeonVM delivers the per-VM leaf through its fixed managed
// TLS directory. No credential or key is accepted by the runtime ISO.
type RuntimePrewarmTrust struct {
	ProtocolVersion   uint32 `json:"protocol_version"`
	Port              uint16 `json:"port"`
	Namespace         string `json:"namespace"`
	ClusterDomain     string `json:"cluster_domain"`
	CertificateIssuer string `json:"certificate_issuer"`
	GatewayCAPEM      string `json:"gateway_ca_pem"`
	PageserverCAPEM   string `json:"pageserver_ca_pem"`
}

func (p *RuntimePrewarmTrust) UnmarshalJSON(raw []byte) error {
	type plain RuntimePrewarmTrust
	var decoded plain
	if err := control.UnmarshalObject(raw, &decoded); err != nil {
		return err
	}
	*p = RuntimePrewarmTrust(decoded)
	return nil
}

func prewarmTrustCertificates(input string) (map[[sha256.Size]byte]struct{}, error) {
	if len(input) == 0 || len(input) > 8<<10 {
		return nil, fmt.Errorf("invalid prewarm trust size")
	}
	certificates := make(map[[sha256.Size]byte]struct{})
	rest := bytes.TrimSpace([]byte(input))
	for len(rest) > 0 {
		if !bytes.HasPrefix(rest, []byte("-----BEGIN CERTIFICATE-----")) {
			return nil, fmt.Errorf("unexpected material in prewarm CA")
		}
		block, tail := pem.Decode(rest)
		if block == nil || block.Type != "CERTIFICATE" || len(block.Headers) != 0 {
			return nil, fmt.Errorf("invalid prewarm CA encoding")
		}
		certificate, err := x509.ParseCertificate(block.Bytes)
		if err != nil || !certificate.IsCA || certificate.KeyUsage&x509.KeyUsageCertSign == 0 {
			return nil, fmt.Errorf("prewarm trust requires a signing CA")
		}
		certificates[sha256.Sum256(certificate.Raw)] = struct{}{}
		rest = bytes.TrimSpace(tail)
	}
	if len(certificates) == 0 {
		return nil, fmt.Errorf("missing prewarm CA")
	}
	return certificates, nil
}

func (p RuntimePrewarmTrust) Validate() error {
	if p.ProtocolVersion != 1 || p.Port < 1024 || len(validation.IsDNS1123Label(p.Namespace)) != 0 ||
		len(validation.IsDNS1123Subdomain(p.ClusterDomain)) != 0 ||
		len(validation.IsDNS1123Subdomain(p.CertificateIssuer)) != 0 {
		return fmt.Errorf("invalid original prewarm listener settings")
	}
	gateway, err := prewarmTrustCertificates(p.GatewayCAPEM)
	if err != nil {
		return err
	}
	pageserver, err := prewarmTrustCertificates(p.PageserverCAPEM)
	if err != nil {
		return err
	}
	for cert := range gateway {
		if _, shared := pageserver[cert]; shared {
			return fmt.Errorf("prewarm Gateway and Pageserver trust require distinct certificates")
		}
	}
	return nil
}

func (p RuntimePrewarmTrust) ServerName(workload string) (string, error) {
	service := workload + RuntimePrewarmServiceSuffix
	server := service + "." + p.Namespace + ".svc." + p.ClusterDomain
	if len(validation.IsDNS1035Label(service)) != 0 || len(validation.IsDNS1123Subdomain(server)) != 0 {
		return "", fmt.Errorf("invalid original prewarm certificate name")
	}
	return server, nil
}

func (p RuntimePrewarmTrust) assets() (map[string][]byte, error) {
	listener, err := json.Marshal(struct {
		ProtocolVersion uint32 `json:"protocol_version"`
		Port            uint16 `json:"port"`
	}{ProtocolVersion: p.ProtocolVersion, Port: p.Port})
	if err != nil {
		return nil, err
	}
	return map[string][]byte{
		RuntimePrewarmListenerAssetName:     listener,
		RuntimePrewarmGatewayCAAssetName:    []byte(p.GatewayCAPEM),
		RuntimePrewarmPageserverCAAssetName: []byte(p.PageserverCAPEM),
	}, nil
}
