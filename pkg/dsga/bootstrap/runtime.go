package bootstrap

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	corev1 "k8s.io/api/core/v1"
)

// Runtime从调用方直接读取并已绑定的原VM/Secret构建启动来源，不含密码或私钥。
// 只处理真正pristine的首次创建；已有owner/history不能装成新Guest。运行后重启/
// 迁移须另走保留旧资源/VM不确定性的受控恢复，不以此包重新初始化epoch1。
func Runtime(vm *vmv1.VirtualMachine, secret *corev1.Secret) (resourceguard.RuntimeDocument, error) {
	return boundRuntime(vm, secret, true)
}

// RuntimeForObservation只复算原immutable启动来源，供资格采集核对实际Guest摘要。
// 与首次启动复用同一v1/v2/v3投影，允许已选主的原日志；不赋予重新启动、
// 清账本或发布资格的权限。调用方仍需比对实际Root/Runner的原Runtime摘要。
func RuntimeForObservation(vm *vmv1.VirtualMachine, secret *corev1.Secret) (resourceguard.RuntimeDocument, error) {
	return boundRuntime(vm, secret, false)
}

func boundRuntime(vm *vmv1.VirtualMachine, secret *corev1.Secret, initial bool) (resourceguard.RuntimeDocument, error) {
	var d resourceguard.RuntimeDocument
	if err := CheckReady(vm, secret, initial); err != nil {
		return d, err
	}
	raw := secret.Data[resourceguard.ResourceSecretKey]
	if len(raw) == 0 || len(raw) > 16*1024 {
		return d, fmt.Errorf("original resource config missing or oversized")
	}
	d = resourceguard.RuntimeDocument{ProtocolVersion: 1, Incarnation: vm.Spec.DSGABootstrap.Incarnation, ConfigSecretUID: string(secret.UID), SourceJSON: append([]byte(nil), raw...)}
	if templates, present := secret.Data[resourceguard.PolicyTemplatesSecretKey]; present {
		_, hasCompute := secret.Data[resourceguard.ComputeStartupSecretKey]
		version, err := resourceguard.RuntimeProtocolForPolicyTemplates(templates, hasCompute)
		if err != nil {
			return d, err
		}
		d.ProtocolVersion = version
		d.PolicyTemplatesJSON = append([]byte(nil), templates...)
		h := sha256.Sum256(templates)
		d.PolicyTemplatesSHA256 = hex.EncodeToString(h[:])
	}
	sum := sha256.Sum256(raw)
	d.SourceSHA256 = hex.EncodeToString(sum[:])
	// 先严格读取同一份完整原resource.json；Compute字段尚未组装时不伪造旧Runtime。
	var source resourceguard.SourceConfig
	err := json.Unmarshal(raw, &source)
	if err == nil {
		err = source.Validate()
	}
	if err != nil {
		return d, err
	}
	if source.Config.VMUID != string(vm.UID) || source.Config.ComputeInstanceID != vm.Spec.DSGABootstrap.ComputeInstanceID {
		return d, fmt.Errorf("resource source differs from original VM")
	}
	var native struct {
		Spec struct {
			Dynamic struct {
				MinimumGuestMemoryBytes uint64 `json:"minimum_guest_memory_bytes"`
				BootstrapBufferBytes    uint64 `json:"bootstrap_buffer_bytes"`
			} `json:"dynamic_shared_buffers"`
		} `json:"spec"`
		Control struct {
			TLS            json.RawMessage                    `json:"tls"`
			PrivatePrewarm *resourceguard.RuntimePrewarmTrust `json:"private_prewarm_tls"`
			JWKS           struct {
				Keys []struct {
					KeyID     string   `json:"kid"`
					Use       string   `json:"use"`
					Ops       []string `json:"key_ops"`
					Algorithm string   `json:"alg"`
					Type      string   `json:"kty"`
					Curve     string   `json:"crv"`
					X         string   `json:"x"`
				} `json:"keys"`
			} `json:"jwks"`
		} `json:"compute_ctl_config"`
	}
	config := secret.Data["config.json"]
	if err := control.ValidateJSON(config, 1<<20, 65536); err != nil {
		return d, err
	}
	if err := json.Unmarshal(config, &native); err != nil {
		return d, err
	}
	upper, err := source.Limits.TotalUpperBytes()
	if err != nil || upper > native.Spec.Dynamic.MinimumGuestMemoryBytes || native.Spec.Dynamic.BootstrapBufferBytes == 0 || d.ProtocolVersion != 4 && uint64(source.Limits.MemoryMaxBytes) < native.Spec.Dynamic.BootstrapBufferBytes {
		return d, fmt.Errorf("resource source does not fit original native bootstrap")
	}
	if d.ProtocolVersion == 4 {
		if err := resourceguard.ValidateGuestPagePoolBootstrapBuffers(d.PolicyTemplatesJSON, source.Limits, native.Spec.Dynamic.BootstrapBufferBytes); err != nil {
			return d, err
		}
	}
	keys := native.Control.JWKS.Keys
	if len(keys) != 1 || keys[0].Use != "sig" || len(keys[0].Ops) != 1 || keys[0].Ops[0] != "verify" || keys[0].Algorithm != "EdDSA" || keys[0].Type != "OKP" || keys[0].Curve != "Ed25519" || keys[0].X != source.ControlPublicKey {
		return d, fmt.Errorf("resource source control key differs from original Compute key")
	}
	// 仅新发行显式选择通用启动。逻辑名称来自原VM metadata，不能把物理
	// ComputeInstanceID当作名称；完整配置仍走原认证configure，不进入ISO/argv。
	if selection, present := secret.Data[resourceguard.ComputeStartupSecretKey]; present {
		// 通用 Guest 的普通 PostgreSQL TLS 仍由现有 Gateway 提供。
		// 专项预热仅开启固定目录和单独入口，走独立的站点信任。
		if len(native.Control.TLS) != 0 && !bytes.Equal(bytes.TrimSpace(native.Control.TLS), []byte("null")) {
			return d, fmt.Errorf("generic Compute runtime cannot select ordinary Guest SQL TLS")
		}
		var selected resourceguard.ComputeStartupSelection
		if len(selection) > 1024 || json.Unmarshal(selection, &selected) != nil || selected.Validate() != nil || d.ProtocolVersion != 3 && d.ProtocolVersion != 4 {
			return d, fmt.Errorf("invalid original generic Compute selection")
		}
		sum := sha256.Sum256(config)
		d.ComputeStartup = &resourceguard.RuntimeComputeStartup{ProtocolVersion: 1, WorkloadName: vm.Name, NativeConfigSHA256: hex.EncodeToString(sum[:]), ControlKeyID: keys[0].KeyID}
		if trust := native.Control.PrivatePrewarm; trust != nil {
			if trust.Namespace != vm.Namespace {
				return d, fmt.Errorf("prewarm trust differs from original VM namespace")
			}
			d.ComputeStartup.PrivatePrewarm = trust
			if err := checkPrewarmVMSpec(&vm.Spec, d.ComputeStartup); err != nil {
				return d, err
			}
		}
		if _, err := d.Source(); err != nil {
			return d, err
		}
	} else if native.Control.PrivatePrewarm != nil {
		return d, fmt.Errorf("prewarm requires the original generic Compute startup selection")
	}
	if _, err := d.Source(); err != nil {
		return d, err
	}
	// 原Secret身份与原预算先核完，再以已分配UID的canonical文档渲染。
	// 有效policy不回填文档/Secret，避免Runtime SHA与Secret UID自引用。
	if d.ProtocolVersion >= 2 {
		canonical, err := json.Marshal(d)
		if err != nil {
			return d, err
		}
		if _, err := resourceguard.RenderRuntimePolicyAssets(canonical); err != nil {
			return d, err
		}
	}
	return d, nil
}

// DecodeRuntime在实际Runner入口用固定上限解压并核对完整VM启动身份。这里没有
// Kube授权能力，不能把手工构造的flag当独立原UID证明；生产flag只由上层可信
// Controller生成。最终Runner/QMP持久fence仍须单独执行，来源不是VM缩容许可。
func DecodeRuntime(spec *vmv1.VirtualMachineSpec, encoded string) ([]byte, error) {
	if spec == nil {
		return nil, fmt.Errorf("missing VM spec")
	}
	if spec.DSGABootstrap == nil {
		if encoded != "" {
			return nil, fmt.Errorf("resource source on unmanaged VM")
		}
		return nil, nil
	}
	b := spec.DSGABootstrap
	if encoded == "" || len(encoded) > 64*1024 || b.ProtocolVersion != 1 || !b.Ready {
		return nil, fmt.Errorf("managed VM lacks original ready resource source")
	}
	compressed, err := base64.StdEncoding.DecodeString(encoded)
	if err != nil {
		return nil, err
	}
	gz, err := gzip.NewReader(bytes.NewReader(compressed))
	if err != nil {
		return nil, err
	}
	defer gz.Close()
	raw, err := io.ReadAll(io.LimitReader(gz, 64*1024+1))
	if err != nil {
		return nil, err
	}
	if len(raw) > 64*1024 {
		return nil, fmt.Errorf("expanded resource source exceeds bound")
	}
	var d resourceguard.RuntimeDocument
	if err := json.Unmarshal(raw, &d); err != nil {
		return nil, err
	}
	s, err := d.Source()
	if err != nil {
		return nil, err
	}
	if d.Incarnation != b.Incarnation || d.ConfigSecretUID != b.ConfigSecretUID || s.Config.VMUID != b.VMUID || s.Config.ComputeInstanceID != b.ComputeInstanceID {
		return nil, fmt.Errorf("runtime resource source differs from ready VM")
	}
	if err := checkPrewarmVMSpec(spec, d.ComputeStartup); err != nil {
		return nil, err
	}
	return raw, nil
}

func checkPrewarmVMSpec(spec *vmv1.VirtualMachineSpec, startup *resourceguard.RuntimeComputeStartup) error {
	if startup == nil || startup.PrivatePrewarm == nil {
		return nil
	}
	trust := startup.PrivatePrewarm
	server, err := trust.ServerName(startup.WorkloadName)
	tls := spec.TLS
	if err != nil || tls == nil || tls.MountPath != resourceguard.FixedManagementTLSPath ||
		tls.ServerName != server || tls.CertificateIssuer != trust.CertificateIssuer ||
		tls.RenewBefore.Duration <= 0 || tls.ExpireAfter.Duration <= tls.RenewBefore.Duration {
		return fmt.Errorf("prewarm certificate differs from original VM startup")
	}
	found := false
	for _, port := range spec.Guest.Ports {
		if port.Name != resourceguard.RuntimePrewarmPortName && port.Port != int(trust.Port) {
			continue
		}
		if found || port.Name != resourceguard.RuntimePrewarmPortName || port.Port != int(trust.Port) || port.Protocol != vmv1.ProtocolTCP {
			return fmt.Errorf("prewarm port differs from original VM startup")
		}
		found = true
	}
	if !found {
		return fmt.Errorf("prewarm port is absent from original VM startup")
	}
	return nil
}

// DecodeRuntimeAssets沿用旧解压上限与ReadyVM绑定，然后增加非授权的ISO策略资产。
// 旧DecodeRuntime仍返回原文档字节；Runner实际写ISO由后继接线执行。
func DecodeRuntimeAssets(spec *vmv1.VirtualMachineSpec, encoded string) (map[string][]byte, error) {
	raw, err := DecodeRuntime(spec, encoded)
	if err != nil {
		return nil, err
	}
	if raw == nil {
		return nil, nil
	}
	assets, err := resourceguard.RenderRuntimePolicyAssets(raw)
	if err != nil {
		return nil, err
	}
	assets[resourceguard.RuntimeResourceAssetName] = append([]byte(nil), raw...)
	return assets, nil
}
