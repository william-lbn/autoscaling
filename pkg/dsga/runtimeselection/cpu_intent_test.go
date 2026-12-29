package runtimeselection

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/policy"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
)

// 仅用合同输入验证序列化和算术。测试不启动 Reader、Owner 或 Runner。
func cpuIntentInput() Selection {
	return Selection{
		Namespace: "compute", Name: "vm", ProtocolVersion: CPUIntentVersion, Generation: 7,
		Instance:      control.Instance{VMUID: "vm-uid", ComputeInstanceID: "compute-id", PGBootID: 3},
		Incarnation:   strings.Repeat("a", 32),
		Qualification: budget.QualificationSource{Claim: budget.ObjectRef{Name: "memory", UID: "source"}, SHA256: strings.Repeat("b", 64)},
		CPU: &CPUIntent{
			ProjectID: "project", BranchID: "branch", EndpointID: "endpoint", EndpointVersion: 8, OperationID: "op",
			Mode: CPUAutomatic, AutomaticConfirmed: true,
			MinimumMillicores: 375, MaximumMillicores: 1000, StepMillicores: 125,
			QualifiedMillicores: []uint32{375, 625, 1000}, IssuedAtUnix: 100, ExpiresAtUnix: 200,
		},
	}
}

func TestCPUIntentProtocolIsolation(t *testing.T) {
	s := cpuIntentInput()
	raw, err := json.Marshal(s)
	var decoded Selection
	if err != nil || json.Unmarshal(raw, &decoded) != nil || !reflect.DeepEqual(decoded, s) || decoded.Digest() != s.Digest() {
		t.Fatal("v4 CPU intent did not round-trip")
	}
	legacy := s
	legacy.ProtocolVersion = 1
	legacy.CPU = nil
	old, err := json.Marshal(legacy)
	if err != nil || strings.Contains(string(old), `"cpu"`) || legacy.Validate() != nil || json.Unmarshal(old, &decoded) != nil || decoded.CPU != nil {
		t.Fatal("legacy wire contract changed")
	}
	for _, v := range []uint32{1, 2, 3, 5} {
		modified := s
		modified.ProtocolVersion = v
		if modified.Validate() == nil {
			t.Fatal("unexpected CPU protocol", v)
		}
	}
	s.CacheAllocationQualification = &budget.QualificationSource{Claim: budget.ObjectRef{Name: "cache", UID: "cache"}, SHA256: strings.Repeat("c", 64)}
	if s.Validate() == nil {
		t.Fatal("v4 reinterpreted an independent cache contract")
	}
	for _, bad := range []string{
		strings.TrimSuffix(string(old), "}") + `,"cpu":null}`,
		strings.Replace(string(old), `"protocol_version":1`, `"protocol_version":4`, 1),
		strings.Replace(string(raw), `"automatic_confirmed":true,`, "", 1),
		strings.Replace(string(raw), `"automatic_confirmed":true`, `"automatic_confirmed":null`, 1),
		strings.Replace(string(raw), `"mode":"automatic"`, `"mode":"automatic","mode":"fixed"`, 1),
		strings.Replace(string(raw), `"endpoint_version":"8"`, `"endpoint_version":8`, 1),
		strings.Replace(string(raw), `"step_millicores"`, `"Step_Millicores"`, 1),
	} {
		if json.Unmarshal([]byte(bad), &decoded) == nil || decoded.Digest() != legacy.Digest() {
			t.Fatal("invalid input accepted or prior selection overwritten")
		}
	}
}

func TestCPUIntentRequiresConsentAndQualifiedGrid(t *testing.T) {
	for _, change := range []func(*CPUIntent){
		func(c *CPUIntent) { c.Mode = "" },
		func(c *CPUIntent) { c.Mode = CPUFixed; c.AutomaticConfirmed = false },
		func(c *CPUIntent) { c.AutomaticConfirmed = false },
		func(c *CPUIntent) { c.StepMillicores = 0 },
		func(c *CPUIntent) { c.QualifiedMillicores = nil },
		func(c *CPUIntent) { c.QualifiedMillicores[1] = 626 },
		func(c *CPUIntent) { c.QualifiedMillicores[1] = c.MinimumMillicores },
		func(c *CPUIntent) { c.QualifiedMillicores = []uint32{375, 875, 625, 1000} },
		func(c *CPUIntent) { c.QualifiedMillicores = []uint32{375, 625} },
		func(c *CPUIntent) { c.QualifiedMillicores = []uint32{625, 1000} },
		func(c *CPUIntent) { c.EndpointVersion = 0 },
		func(c *CPUIntent) { c.OperationID = "" },
		func(c *CPUIntent) { c.IssuedAtUnix = c.ExpiresAtUnix },
		func(c *CPUIntent) { c.ExpiresAtUnix = ^control.Uint64(0) },
	} {
		s := cpuIntentInput()
		change(s.CPU)
		if s.Validate() == nil {
			t.Fatal("inconsistent CPU choice accepted")
		}
	}
}

func cpuAppliedInput(s Selection) Status {
	return Status{State: "applied", AppliedGeneration: s.Generation, DesiredGeneration: s.Generation,
		AppliedSHA256: s.Digest(), DesiredSHA256: s.Digest()}
}

func TestCPUFixedChoiceCannotBecomeAutomatic(t *testing.T) {
	s := cpuIntentInput()
	s.Automatic = &policy.Config{
		Targets:               []policy.Target{{VMMemoryBytes: 512 << 20, Buffers: 512}, {VMMemoryBytes: 1 << 30, Buffers: 1024}},
		SampleIntervalSeconds: 1, MaximumSampleGapSeconds: 5, GrowWindowSeconds: 2, ShrinkWindowSeconds: 4,
		CooldownSeconds: 6, RequestDeadlineSeconds: 120, ShrinkThresholdPermille: 200,
		GrowThresholdPermille: 800, EmergencyThresholdPermille: 950,
	}
	c := s.CPU
	c.MaximumMillicores = c.MinimumMillicores
	c.QualifiedMillicores = []uint32{c.MinimumMillicores}
	if s.Validate() == nil {
		t.Fatal("single value disguised as automatic")
	}
	c.Mode = CPUFixed
	c.AutomaticConfirmed = false
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	at := time.Unix(150, 0)
	active := CPUAuthority{Active: true, Instance: s.Instance, Intent: *c}
	before := s.Digest()
	for _, target := range []uint32{c.MinimumMillicores, 625} {
		if s.checkCPUApproval(at, cpuAppliedInput(s), active, target) == nil || s.Digest() != before {
			t.Fatal("fixed selection granted a proposal or drifted")
		}
	}
	s.ProtocolVersion = 1
	s.CPU = nil
	if s.Validate() != nil || s.checkCPUApproval(at, cpuAppliedInput(s), active, 625) == nil {
		t.Fatal("legacy automatic memory must remain valid without acquiring CPU authority")
	}
}

func TestCPUIntentRejectsMissingRuntimeEvidence(t *testing.T) {
	s := cpuIntentInput()
	active := CPUAuthority{Active: true, Instance: s.Instance, Intent: *cpuIntentInput().CPU}
	applied := cpuAppliedInput(s)
	at := time.Unix(150, 0)
	if s.CheckAutomaticCPUTarget(at, applied, active, nil, runnercpu.Observation{}, 625) == nil ||
		s.CheckAutomaticCPUTarget(at, applied, active, &vmv1.VirtualMachine{}, runnercpu.Observation{}, 625) == nil ||
		s.CheckAutomaticCPUTarget(at, Status{}, active, nil, runnercpu.Observation{}, 625) == nil ||
		s.checkCPUApproval(at, Status{}, active, 625) == nil {
		t.Fatal("missing VM, Runner or applied selection was accepted")
	}
}

func TestCPUIntentNeedsCurrentOriginalApproval(t *testing.T) {
	s := cpuIntentInput()
	active := CPUAuthority{Active: true, Instance: s.Instance, Intent: *cpuIntentInput().CPU}
	applied := cpuAppliedInput(s)
	at := time.Unix(int64(s.CPU.IssuedAtUnix), 0)
	if err := s.checkCPUApproval(at, applied, active, 625); err != nil {
		t.Fatal(err)
	}
	for _, target := range []uint32{250, 500, 626, 1125} {
		if s.checkCPUApproval(at, applied, active, target) == nil {
			t.Fatal("unqualified CPU target", target)
		}
	}
	for _, when := range []time.Time{time.Time{}, at.Add(-time.Nanosecond), time.Unix(int64(s.CPU.ExpiresAtUnix), 0)} {
		if s.checkCPUApproval(when, applied, active, 625) == nil {
			t.Fatal("expired or premature selection")
		}
	}
	for _, mutate := range []func(*CPUAuthority){
		func(a *CPUAuthority) { a.Active = false },
		func(a *CPUAuthority) { a.Instance.PGBootID++ },
		func(a *CPUAuthority) { a.Intent.EndpointVersion++ },
		func(a *CPUAuthority) { a.Intent.ProjectID = "other" },
		func(a *CPUAuthority) { a.Intent.BranchID = "other" },
		func(a *CPUAuthority) { a.Intent.EndpointID = "other" },
		func(a *CPUAuthority) { a.Intent.OperationID = "other" },
		func(a *CPUAuthority) { a.Intent.AutomaticConfirmed = false },
		func(a *CPUAuthority) { a.Intent.QualifiedMillicores = []uint32{375, 1000} },
	} {
		changed := active
		mutate(&changed)
		if s.checkCPUApproval(at, applied, changed, 625) == nil {
			t.Fatal("stale or revoked endpoint approval accepted")
		}
	}
	for _, mutate := range []func(*Status){
		func(a *Status) { a.State = "waiting_for_original_owner" },
		func(a *Status) { a.DesiredGeneration++ },
		func(a *Status) { a.AppliedGeneration-- },
		func(a *Status) { a.DesiredSHA256 = "" },
		func(a *Status) { a.AppliedSHA256 = "" },
	} {
		changed := applied
		mutate(&changed)
		if s.checkCPUApproval(at, changed, active, 625) == nil {
			t.Fatal("unapplied selection accepted")
		}
	}
	s.Generation++
	s.SuspensionOperation = "suspend"
	if s.Validate() != nil || s.checkCPUApproval(at, cpuAppliedInput(s), active, 625) == nil {
		t.Fatal("suspension must preserve history and block new proposals")
	}
}

func TestCPUIntentKeepsQuotaAndCommitmentsSeparate(t *testing.T) {
	c := cpuIntentInput().CPU
	quantity := *resource.NewMilliQuantity(1750, resource.DecimalSI)
	spec := vmv1.VirtualMachineSpec{
		DSGABootstrap: &vmv1.DSGABootstrap{RuntimeContractVersion: vmv1.RuntimeContractFixedCPU},
		Guest:         vmv1.Guest{CPUs: vmv1.CPUs{Min: 250, Use: 375, Max: 1500}},
		PodResources:  core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: quantity}, Limits: core.ResourceList{core.ResourceCPU: quantity}},
	}
	// 只验证不同口径的数值关系，未提供运行身份的值不能当作成功读回。
	input := runnercpu.Observation{MaximumMillicores: 1500, CommittedMillicores: 1750, TargetMillicores: 375,
		NodeCommitment: runnercpu.NodeCommitment{CommittedMillicores: 1900}}
	if err := c.checkCPUEnvelope(&spec, input, 625); err != nil {
		t.Fatal(err)
	}
	if c.checkCPUEnvelope(&spec, input, 375) == nil {
		t.Fatal("duplicate target")
	}
	for _, change := range []func(*runnercpu.Observation){
		func(o *runnercpu.Observation) { o.MaximumMillicores = c.MaximumMillicores },
		func(o *runnercpu.Observation) { o.CommittedMillicores = o.MaximumMillicores },
		func(o *runnercpu.Observation) { o.NodeCommitment.CommittedMillicores = 1700 },
		func(o *runnercpu.Observation) { o.TargetMillicores = 1000 },
	} {
		modified := input
		change(&modified)
		if c.checkCPUEnvelope(&spec, modified, 625) == nil {
			t.Fatal("inconsistent capacity or unresolved target")
		}
	}
	spec.Guest.CPUs.Use = 500
	input.TargetMillicores = 500
	if c.checkCPUEnvelope(&spec, input, 625) == nil {
		t.Fatal("unqualified original target")
	}
	spec.Guest.CPUs.Use = 375
	input.TargetMillicores = 375
	spec.PodResources.Limits[core.ResourceCPU] = *resource.NewMilliQuantity(2000, resource.DecimalSI)
	if c.checkCPUEnvelope(&spec, input, 625) == nil {
		t.Fatal("CPU burst replaced a guaranteed reservation")
	}
}
