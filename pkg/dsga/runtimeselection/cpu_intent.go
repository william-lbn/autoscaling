package runtimeselection

import (
	"fmt"
	"math"
	"reflect"
	"slices"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
)

// v4 与 VM RuntimeContractVersion 分属两种合同。仅受信控制面可发布 v4。
// 原平台选择的 instance、incarnation、generation 和资格仍然必需。
const CPUIntentVersion uint32 = 4

type CPUMode string

const (
	CPUFixed     CPUMode = "fixed"
	CPUAutomatic CPUMode = "automatic"
)

// CPUIntent 记录用户明确确认的 CPU 模式和当次可用档位。自动内存、
// 允许的最高 CPU、Pod 承诺或当前 Use 均不提供用户对自动 CPU 的确认。
// OperationID 指控制面接受的原操作，必须和端点版本及原分支一同核对。
type CPUIntent struct {
	ProjectID           string         `json:"project_id"`
	BranchID            string         `json:"branch_id"`
	EndpointID          string         `json:"endpoint_id"`
	EndpointVersion     control.Uint64 `json:"endpoint_version"`
	OperationID         string         `json:"operation_id"`
	Mode                CPUMode        `json:"mode"`
	AutomaticConfirmed  bool           `json:"automatic_confirmed"`
	MinimumMillicores   uint32         `json:"minimum_millicores"`
	MaximumMillicores   uint32         `json:"maximum_millicores"`
	StepMillicores      uint32         `json:"step_millicores"`
	QualifiedMillicores []uint32       `json:"qualified_millicores"`
	IssuedAtUnix        control.Uint64 `json:"issued_at_unix"`
	ExpiresAtUnix       control.Uint64 `json:"expires_at_unix"`
}

func (c *CPUIntent) UnmarshalJSON(raw []byte) error {
	type plain CPUIntent
	var p plain
	if err := control.UnmarshalObject(raw, &p); err != nil {
		return err
	}
	next := CPUIntent(p)
	if err := next.Validate(); err != nil {
		return err
	}
	*c = next
	return nil
}

// Validate 只检查原件结构。到期后仍须可读、可核对、可暂停，禁止新提议。
func (c CPUIntent) Validate() error {
	if control.ValidateID(c.ProjectID, "project") != nil || control.ValidateID(c.BranchID, "branch") != nil ||
		control.ValidateID(c.EndpointID, "endpoint") != nil || control.ValidateID(c.OperationID, "operation") != nil ||
		c.EndpointVersion == 0 || c.EndpointVersion > math.MaxInt64 || c.IssuedAtUnix == 0 ||
		c.IssuedAtUnix >= c.ExpiresAtUnix || c.ExpiresAtUnix > math.MaxInt64 {
		return fmt.Errorf("invalid CPU approval identity, revision or validity interval")
	}
	minimum, maximum, step := c.MinimumMillicores, c.MaximumMillicores, c.StepMillicores
	if c.Mode != CPUFixed && c.Mode != CPUAutomatic || (c.Mode == CPUAutomatic) != c.AutomaticConfirmed ||
		(c.Mode == CPUFixed) != (minimum == maximum) || minimum == 0 || minimum > maximum ||
		int64(maximum) > vmv1.RuntimeMaximumMillicores || step == 0 {
		return fmt.Errorf("inconsistent CPU mode, confirmation or range")
	}
	targets := c.QualifiedMillicores
	if len(targets) == 0 || targets[0] != minimum || targets[len(targets)-1] != maximum {
		return fmt.Errorf("CPU endpoints must be independently qualified")
	}
	for i, t := range targets {
		// 采用与 Runner 独立读回一致的带宽精度。稀疏档位之间不能自行插值。
		quota := runnercpu.Observation{PeriodUS: runnercpu.PeriodUS, QuotaUS: uint64(t) * runnercpu.PeriodUS / 1000}
		actual, err := quota.Millicores()
		if err != nil || actual != t || t%step != 0 || i > 0 && t <= targets[i-1] {
			return fmt.Errorf("invalid CPU target grid or quota")
		}
	}
	return nil
}

// CPUAuthority 来自当次独立复核的原端点、操作和原 Runner 出生记录。
// 不从待验的选择、VM 标签、需求信号或缓存复制。调用者负责来源鉴权与时效。
type CPUAuthority struct {
	Active       bool
	Instance     control.Instance
	Intent       CPUIntent
	Runner       runnercpu.Identity
	LedgerOrigin string
}

func (s Selection) checkAppliedCPU(now time.Time, applied Status, target uint32) error {
	if s.Validate() != nil || s.CPU == nil || s.SuspensionOperation != "" || s.CPU.Mode != CPUAutomatic ||
		!s.CPU.AutomaticConfirmed ||
		now.IsZero() || now.Unix() < int64(s.CPU.IssuedAtUnix) || now.Unix() >= int64(s.CPU.ExpiresAtUnix) {
		return fmt.Errorf("no current automatic CPU approval for this instance")
	}
	if applied.State != "applied" || applied.AppliedGeneration != s.Generation || applied.DesiredGeneration != s.Generation ||
		applied.AppliedSHA256 != s.Digest() || applied.DesiredSHA256 != applied.AppliedSHA256 {
		return fmt.Errorf("CPU selection is not the applied owner generation")
	}
	if _, ok := slices.BinarySearch(s.CPU.QualifiedMillicores, target); !ok {
		return fmt.Errorf("CPU target not explicitly qualified")
	}
	return nil
}

func (s Selection) checkCPUApproval(now time.Time, applied Status, current CPUAuthority, target uint32) error {
	if err := s.checkAppliedCPU(now, applied, target); err != nil {
		return err
	}
	if !current.Active || current.Instance != s.Instance || !reflect.DeepEqual(current.Intent, *s.CPU) {
		return fmt.Errorf("independent CPU approval does not match this instance")
	}
	return nil
}

// CheckAutomaticCPUTarget 仅做只读的必要条件检查，不返回许可、命令或新资源值。
// 必须传入当前 Owner 下原 cpureader 成功核实的同次观测。执行方还须独立确认
// 选主、原日志、无待决操作、预算、需求及写入前的版本条件。失败保持原值。
func (s Selection) CheckAutomaticCPUTarget(now time.Time, applied Status, current CPUAuthority, vm *vmv1.VirtualMachine, observed runnercpu.Observation, target uint32) error {
	if err := s.checkCPUApproval(now, applied, current, target); err != nil {
		return err
	}
	if observed.Identity != current.Runner || observed.NodeCommitment.LedgerOrigin != current.LedgerOrigin {
		return fmt.Errorf("unconfirmed original CPU execution or Node commitment")
	}
	return s.checkObservedCPU(vm, observed, target)
}

// CheckCPUObservation bounds a read-only estimate for the applied user
// selection. It provides no independent approval and cannot grant a write.
func (s Selection) CheckCPUObservation(now time.Time, applied Status, vm *vmv1.VirtualMachine, observed runnercpu.Observation, target uint32) error {
	if err := s.checkAppliedCPU(now, applied, target); err != nil {
		return err
	}
	return s.checkObservedCPU(vm, observed, target)
}

func (s Selection) checkObservedCPU(vm *vmv1.VirtualMachine, observed runnercpu.Observation, target uint32) error {
	if vm == nil || observed.Pending || observed.ObservationNonce == "" || observed.Validate() != nil {
		return fmt.Errorf("missing original VM or unconfirmed Runner CPU observation")
	}
	held, err := vm.DSGABootstrapHeld()
	if err != nil || held || vm.Spec.DSGABootstrap == nil || vm.DeletionTimestamp != nil || vm.Generation <= 0 ||
		vm.ResourceVersion == "" || vm.Namespace != s.Namespace || vm.Name != s.Name || string(vm.UID) != s.Instance.VMUID ||
		vm.Labels["neon-control/project-id"] != s.CPU.ProjectID || vm.Labels["neon-control/endpoint-id"] != s.CPU.EndpointID ||
		vm.Status.Phase != vmv1.VmRunning || vm.Status.RestartCount != 0 || vm.Status.PodName == "" ||
		vm.Spec.CpuScalingMode == nil || *vm.Spec.CpuScalingMode != vmv1.CpuScalingModeSysfs {
		return fmt.Errorf("original running CPU VM unavailable")
	}
	b := vm.Spec.DSGABootstrap
	if b.RuntimeContractVersion != vmv1.RuntimeContractFixedCPU || b.Incarnation != s.Incarnation ||
		b.ComputeInstanceID != s.Instance.ComputeInstanceID || observed.Identity.VMUID != s.Instance.VMUID ||
		observed.Identity.ComputeInstanceID != s.Instance.ComputeInstanceID || observed.Identity.Incarnation != s.Incarnation ||
		observed.Generation != vm.Generation || !b.Ready || b.VMUID != s.Instance.VMUID {
		return fmt.Errorf("unconfirmed original CPU execution or Node commitment")
	}
	return s.CPU.checkCPUEnvelope(&vm.Spec, observed, target)
}

func (c CPUIntent) checkCPUEnvelope(spec *vmv1.VirtualMachineSpec, observed runnercpu.Observation, target uint32) error {
	// 三种不同的上限。VM 声明覆盖用户目标，Runner 固定承诺覆盖 VM，
	// Node 账本还含同 Pod 的其他成本。任何一项都不能代替用户目标。
	maximum, runner, err := spec.DSGARuntimeCPUBudget()
	if err != nil || c.MinimumMillicores < uint32(spec.Guest.CPUs.Min) || c.MaximumMillicores > maximum ||
		observed.MaximumMillicores != maximum || observed.CommittedMillicores != runner ||
		observed.NodeCommitment.CommittedMillicores < uint64(runner) {
		return fmt.Errorf("CPU envelope is not covered by the original reservations")
	}
	// Use 只用于判定原单是否收敛，绝不反推固定或自动。新目标必须与已完成值不同。
	use := uint32(spec.Guest.CPUs.Use)
	if _, ok := slices.BinarySearch(c.QualifiedMillicores, use); !ok || observed.TargetMillicores != use || target == use {
		return fmt.Errorf("current CPU target is unchanged or not reconciled")
	}
	return nil
}
