// Package migrationprofile freezes portable execution requirements independently
// from CPU entitlement, Host backing and each Node's actual qualification source.
package migrationprofile

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"regexp"
	"strings"
)

const ProtocolVersion uint32 = 1
const Scope = "neon-dsga-portable-migration-profile-v1"
const ConfigMapKey = "migration-profile.json"
const RootDiskFullPrecopy = "full-precopy"
const NetworkSingleReady = "single-ready-service-v1"
const SourceExitBeforeTarget = "unique-wait-before-target-cont"
const MaxDefinitionBytes = 16384

var cpuName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_.-]{0,127}$`)

type QEMUABI struct {
	Accelerator            string    `json:"accelerator"`
	BinarySHA256           string    `json:"binary_sha256"`
	Version                [3]uint32 `json:"version"`
	MachineType            string    `json:"machine_type"`
	CPUModel               string    `json:"cpu_model"`
	ExpandedCPUModelSHA256 string    `json:"expanded_cpu_model_sha256"`
}

// Definition是要求，不是Source/Target报告；各Node的真实报告分别独立绑定它。
// 首协议只支持明确x86 q35机器族；机器版本来自固定QEMU版本，拒别名q35/pc。
// CPU只允许一个命名model，属性由固定QEMU及实际full expansion摘要冻结；
// 不接任意-cpu追加串，也不把host/max的当前机器状态当可移植模型。
// 原全命令必须保留-only-migratable；固定8.1.5的命名CPU没有host专用migratable属性。
// accelerator必须显式冻结，KVM不可用不能静默回退为TCG。
type Definition struct {
	ProtocolVersion        uint32  `json:"protocol_version"`
	Scope                  string  `json:"scope"`
	ID                     string  `json:"id"`
	Architecture           string  `json:"architecture"`
	RuntimeContractVersion uint32  `json:"runtime_contract_version"`
	QEMU                   QEMUABI `json:"qemu"`
	GuestKernelSHA256      string  `json:"guest_kernel_sha256"`
	RootDiskMode           string  `json:"root_disk_mode"`
	NetworkMode            string  `json:"network_mode"`
	SourceExitMode         string  `json:"source_exit_mode"`
}

func digest(v string) bool {
	raw, err := hex.DecodeString(v)
	return err == nil && len(raw) == 32 && hex.EncodeToString(raw) == v
}
func (d Definition) Validate() error {
	if d.ProtocolVersion != ProtocolVersion || d.Scope != Scope || control.ValidateID(d.ID, "original migration profile ID") != nil || d.Architecture != "amd64" || (d.QEMU.Accelerator != "kvm" && d.QEMU.Accelerator != "tcg") || !vmv1.RuntimeHasFixedCPU(d.RuntimeContractVersion) || d.QEMU.Version[0] == 0 || d.QEMU.MachineType != fmt.Sprintf("pc-q35-%d.%d", d.QEMU.Version[0], d.QEMU.Version[1]) || !cpuName.MatchString(d.QEMU.CPUModel) || d.RootDiskMode != RootDiskFullPrecopy || d.NetworkMode != NetworkSingleReady || d.SourceExitMode != SourceExitBeforeTarget {
		return fmt.Errorf("unsupported complete portable precopy profile definition")
	}
	switch strings.ToLower(d.QEMU.CPUModel) {
	case "host", "max", "base":
		return fmt.Errorf("migration requires a frozen named portable CPU model")
	}
	for _, v := range []string{d.QEMU.BinarySHA256, d.QEMU.ExpandedCPUModelSHA256, d.GuestKernelSHA256} {
		if !digest(v) {
			return fmt.Errorf("complete original migration ABI/kernel digest required")
		}
	}
	return nil
}
func (d *Definition) UnmarshalJSON(raw []byte) error {
	type plain Definition
	var p plain
	if err := control.UnmarshalObjectBounded(raw, &p, MaxDefinitionBytes, 128); err != nil {
		return err
	}
	value := Definition(p)
	if err := value.Validate(); err != nil {
		return err
	}
	*d = value
	return nil
}
func ContentSHA256(raw []byte) string { sum := sha256.Sum256(raw); return hex.EncodeToString(sum[:]) }
func Encode(d Definition) ([]byte, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return json.Marshal(d)
}

// 只有已读的定义生成这两个参数；执行器仍必须核实际二进制、full expansion、
// 机器/内核和原Node持有，不能把本纯函数当执行或迁移许可。
func (d Definition) QEMUArguments() ([]string, error) {
	if err := d.Validate(); err != nil {
		return nil, err
	}
	return []string{"-machine", d.QEMU.MachineType, "-cpu", d.QEMU.CPUModel + ",enforce=on"}, nil
}
