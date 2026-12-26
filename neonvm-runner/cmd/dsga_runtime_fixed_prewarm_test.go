package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"math/big"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/kdomanski/iso9660/util"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootstrap"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/util/gzip64"
	"github.com/stretchr/testify/require"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

// 旧 v3 ISO 夹具只验证序列化。保留其过低上界的拒绝断言，并从同一份
// 原始文档生成符合受管 Runner 固定 512 MiB 启动要求的策略与摘要。
func fixedPrewarmV3Assets(t *testing.T) map[string][]byte {
	t.Helper()
	assets := runtimeISOFixture(t, 3)
	require.EqualError(t, configureRuntimeBootRequirements(runnerBootModelConfig(), assets), "fixed initial base exceeds original boot upper")
	var doc resourceguard.RuntimeDocument
	require.NoError(t, json.Unmarshal(assets[runtimeResourceAsset], &doc))
	old := []byte(`"boot_memory_upper_bytes":"268435456"`)
	require.Equal(t, 1, bytes.Count(doc.PolicyTemplatesJSON, old))
	doc.PolicyTemplatesJSON = bytes.Replace(doc.PolicyTemplatesJSON, old, []byte(`"boot_memory_upper_bytes":"536870912"`), 1)
	sum := sha256.Sum256(doc.PolicyTemplatesJSON)
	doc.PolicyTemplatesSHA256 = hex.EncodeToString(sum[:])
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	assets, err = resourceguard.RenderRuntimePolicyAssets(raw)
	require.NoError(t, err)
	assets[runtimeResourceAsset] = raw
	return assets
}

// 从已有的原始 v3 夹具派生两份独立公有 CA，不接触站点或证书签发服务。
func fixedPrewarmModel(t *testing.T) (*Config, *vmv1.VirtualMachineSpec, map[string][]byte) {
	t.Helper()
	ca := func(serial int64) string {
		t.Helper()
		pub, key, err := ed25519.GenerateKey(rand.Reader)
		require.NoError(t, err)
		tmpl := x509.Certificate{SerialNumber: big.NewInt(serial), BasicConstraintsValid: true, IsCA: true, KeyUsage: x509.KeyUsageCertSign}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, pub, key)
		require.NoError(t, err)
		return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}))
	}
	var doc resourceguard.RuntimeDocument
	require.NoError(t, json.Unmarshal(fixedPrewarmV3Assets(t)[runtimeResourceAsset], &doc))
	doc.ComputeStartup.PrivatePrewarm = &resourceguard.RuntimePrewarmTrust{
		ProtocolVersion: 1, Port: 18443, Namespace: "compute", ClusterDomain: "site.internal",
		CertificateIssuer: "managed-compute", GatewayCAPEM: ca(1), PageserverCAPEM: ca(2),
	}
	raw, err := json.Marshal(doc)
	require.NoError(t, err)
	spec := runnerBootModelSpec()
	spec.TLS = &vmv1.TLSProvisioning{
		ServerName: "cp-original-prewarm-private.compute.svc.site.internal",
		MountPath:  resourceguard.FixedManagementTLSPath, CertificateIssuer: "managed-compute",
		ExpireAfter: metav1.Duration{Duration: 72 * time.Hour}, RenewBefore: metav1.Duration{Duration: 24 * time.Hour},
	}
	spec.Guest.Ports = []vmv1.Port{{Name: resourceguard.RuntimePrewarmPortName, Port: 18443, Protocol: vmv1.ProtocolTCP}}
	cfg := runnerBootModelConfig()
	cfg.resourceDump = gzip64.Encode(raw)
	assets, err := bootstrap.DecodeRuntimeAssets(spec, cfg.resourceDump)
	require.NoError(t, err)
	require.NoError(t, configureRuntimeBootRequirements(cfg, assets))
	require.NotNil(t, cfg.initialBootstrap)
	require.Equal(t, uint64(512<<20), cfg.initialBootstrap.OriginalBaseBytes)
	return cfg, spec, assets
}

func TestFixedRuntimeAcceptsOnlySealedPrivatePrewarmTLS(t *testing.T) {
	cfg, spec, _ := fixedPrewarmModel(t)
	require.NoError(t, validateFixedRuntimeVMSpec(cfg, spec))
	for name, change := range map[string]func(*vmv1.VirtualMachineSpec){
		"issuer":    func(s *vmv1.VirtualMachineSpec) { s.TLS.CertificateIssuer = "other" },
		"dns":       func(s *vmv1.VirtualMachineSpec) { s.TLS.ServerName = "other-prewarm-private.compute.svc.site.internal" },
		"path":      func(s *vmv1.VirtualMachineSpec) { s.TLS.MountPath = "/tmp/management" },
		"renewal":   func(s *vmv1.VirtualMachineSpec) { s.TLS.RenewBefore = s.TLS.ExpireAfter },
		"port":      func(s *vmv1.VirtualMachineSpec) { s.Guest.Ports[0].Port++ },
		"protocol":  func(s *vmv1.VirtualMachineSpec) { s.Guest.Ports[0].Protocol = vmv1.ProtocolUDP },
		"duplicate": func(s *vmv1.VirtualMachineSpec) { s.Guest.Ports = append(s.Guest.Ports, s.Guest.Ports[0]) },
		"vm":        func(s *vmv1.VirtualMachineSpec) { s.DSGABootstrap.VMUID = "another" },
		"extra-disk": func(s *vmv1.VirtualMachineSpec) {
			s.Disks = []vmv1.Disk{{Name: "tls-keys", MountPath: s.TLS.MountPath}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			changed := spec.DeepCopy()
			change(changed)
			require.Error(t, validateFixedRuntimeVMSpec(cfg, changed))
		})
	}
	missing := spec.DeepCopy()
	missing.TLS = nil
	_, err := bootstrap.DecodeRuntimeAssets(missing, cfg.resourceDump)
	require.Error(t, err)
	// 有 TLS 却没有私有预热授权时，旧版和通用 v3 都要拒绝。
	for _, version := range []uint32{2, 3} {
		plain := runnerBootModelConfig()
		var assets map[string][]byte
		if version == 3 {
			assets = fixedPrewarmV3Assets(t)
		} else {
			assets = runtimeISOFixture(t, version)
		}
		plain.resourceDump = gzip64.Encode(assets[runtimeResourceAsset])
		require.NoError(t, configureRuntimeBootRequirements(plain, assets))
		require.Error(t, validateFixedRuntimeVMSpec(plain, spec))
	}
	cfg.initialBootstrap.RuntimeJSON = append(cfg.initialBootstrap.RuntimeJSON, ' ')
	require.Error(t, validateFixedRuntimeVMSpec(cfg, spec))
}

func TestFixedPrewarmPublicISOAndLegacyTLSDirectory(t *testing.T) {
	cfg, spec, assets := fixedPrewarmModel(t)
	require.NoError(t, validateFixedRuntimeVMSpec(cfg, spec))
	disks := runtimeISODisks(cfg, spec)
	require.Empty(t, disks)
	require.Len(t, assets, 10)
	for _, name := range []string{resourceguard.RuntimePrewarmGatewayCAAssetName, resourceguard.RuntimePrewarmPageserverCAAssetName, resourceguard.RuntimePrewarmListenerAssetName} {
		require.Contains(t, assets, name)
	}
	dir := t.TempDir()
	path := filepath.Join(dir, "runtime.iso")
	require.NoError(t, writeRuntimeISOContent(func() (*os.File, error) {
		return os.Create(path)
	}, nil, nil, nil, nil, disks, false, nil, nil, assets))
	f, err := os.Open(path)
	require.NoError(t, err)
	defer f.Close()
	out := filepath.Join(dir, "files")
	require.NoError(t, util.ExtractImageToDirectory(f, out))
	entries, err := os.ReadDir(out)
	require.NoError(t, err)
	require.Len(t, entries, len(assets))
	for name, want := range assets {
		diskName, err := resourceguard.RuntimeISOAssetName(name)
		require.NoError(t, err)
		got, err := os.ReadFile(filepath.Join(out, diskName))
		require.NoError(t, err)
		require.Equal(t, want, got)
	}
	legacy := runtimeISODisks(&Config{}, spec)
	require.Len(t, legacy, 1)
	require.Equal(t, "tls-keys", legacy[0].Name)
	require.Equal(t, spec.TLS.MountPath, legacy[0].MountPath)
	require.NotNil(t, legacy[0].Watch)
	require.True(t, *legacy[0].Watch)
	before, err := os.ReadFile(path)
	require.NoError(t, err)
	require.NotEmpty(t, before)
	require.EqualError(t, createISO9660runtime(path, nil, nil, nil, nil, legacy, false, nil, nil, assets),
		"fixed runtime ISO rejects legacy executable or mount inputs")
	after, err := os.ReadFile(path)
	require.NoError(t, err)
	require.Equal(t, before, after)
}
