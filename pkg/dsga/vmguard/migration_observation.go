package vmguard

import (
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

const MigrationExecutionScope = "original-runner-migration-execution-readback-v1"

// MigrationExecutionReadback是同原child的实际只读事实，不是迁移许可。CPU
// expansion只描述该QEMU实际展开的配置；不能独立替代Guest CPUID、全入口
// CPU/Host预算、跨Host存储/网络资格或Root/PG各自的耐久idle检查。
type MigrationExecutionReadback struct {
	HostKernel              *hostbacking.KernelFacts `json:"host_kernel,omitempty"`
	ProtocolVersion         uint32                   `json:"protocol_version"`
	Scope                   string                   `json:"scope"`
	ObservationNonce        string                   `json:"observation_nonce"`
	ObservedBootTimeNS      uint64                   `json:"observed_boot_time_ns"`
	Identity                Identity                 `json:"identity"`
	BirthClaim              budget.ObjectRef         `json:"birth_claim"`
	StateClaim              budget.ObjectRef         `json:"state_claim"`
	Owner                   journal.Owner            `json:"owner"`
	VMGeneration            int64                    `json:"vm_generation"`
	QEMUPID                 uint32                   `json:"qemu_pid"`
	QEMUStartTicks          uint64                   `json:"qemu_start_ticks"`
	MemoryRecordSequence    control.Uint64           `json:"memory_record_sequence"`
	MemoryRecordSHA256      string                   `json:"memory_record_sha256"`
	InitialSourceSHA256     string                   `json:"initial_source_sha256"`
	InitialCompletionSHA256 string                   `json:"initial_completion_sha256"`
	FrozenCommandSHA256     string                   `json:"frozen_command_sha256"`
	QEMUExecutableSHA256    string                   `json:"qemu_executable_sha256"`
	QEMUVersion             [3]uint32                `json:"qemu_version"`
	MachineArgument         string                   `json:"machine_argument"`
	CPUArgument             string                   `json:"cpu_argument"`
	CPUModelExpansionSHA256 string                   `json:"cpu_model_expansion_sha256"`
	ConfigurationSHA256     string                   `json:"configuration_sha256"`
	MaximumVCPUs            uint32                   `json:"maximum_vcpus"`
	BaseBytes               control.Uint64           `json:"base_bytes"`
	Memory                  Observation              `json:"memory"`
	Status                  string                   `json:"status"`
	Running                 bool                     `json:"running"`
}

func (v MigrationExecutionReadback) Validate() error {
	if !((v.ProtocolVersion == 1 && v.Scope == MigrationExecutionScope && v.HostKernel == nil) || (v.ProtocolVersion == 2 && v.Scope == "original-runner-migration-execution-readback-v2" && v.HostKernel != nil)) || runnercpu.ValidateObservationNonce(v.ObservationNonce) != nil || v.ObservedBootTimeNS == 0 || v.Identity.Validate() != nil || v.BirthClaim.Validate() != nil || v.StateClaim.Validate() != nil || v.Owner.Validate() != nil || v.VMGeneration <= 0 || v.QEMUPID == 0 || v.QEMUStartTicks == 0 || v.MemoryRecordSequence == 0 || v.MaximumVCPUs == 0 || v.MaximumVCPUs > 64 || v.BaseBytes == 0 || v.BaseBytes > v.Identity.MinimumBytes || v.BaseBytes%v.Identity.BlockBytes != 0 || v.Memory.validate(v.Identity) != nil || v.Memory.ActualBytes != v.Memory.RequestedBytes || v.QEMUVersion == [3]uint32{} || len(v.MachineArgument) == 0 || len(v.MachineArgument) > 512 || len(v.CPUArgument) == 0 || len(v.CPUArgument) > 128 {
		return fmt.Errorf("incomplete original Runner migration execution readback")
	}
	if v.HostKernel != nil && (v.HostKernel.Validate() != nil || v.HostKernel.QEMUPID != v.QEMUPID || v.HostKernel.QEMUStartTicks != v.QEMUStartTicks) {
		return fmt.Errorf("foreign original Host kernel observation")
	}
	if v.HostKernel != nil {
		if err := v.HostKernel.Validate(); err != nil {
			return err
		}
		if v.HostKernel.QEMUPID != v.QEMUPID || v.HostKernel.QEMUStartTicks != v.QEMUStartTicks || v.HostKernel.ObservedBootTimeNS < v.ObservedBootTimeNS {
			return fmt.Errorf("Host kernel facts changed original process or observation window")
		}
	}
	for _, s := range []string{v.MemoryRecordSHA256, v.InitialSourceSHA256, v.InitialCompletionSHA256, v.FrozenCommandSHA256, v.QEMUExecutableSHA256, v.CPUModelExpansionSHA256, v.ConfigurationSHA256} {
		if !digestValid(s) {
			return fmt.Errorf("invalid original migration execution digest")
		}
	}
	switch v.Status {
	case "running":
		if !v.Running {
			return fmt.Errorf("QMP running status is inconsistent")
		}
	case "paused", "postmigrate", "inmigrate", "prelaunch", "finish-migrate":
		if v.Running {
			return fmt.Errorf("QMP stopped status is inconsistent")
		}
	default:
		return fmt.Errorf("unsupported actual QMP state for migration observation")
	}
	return nil
}
