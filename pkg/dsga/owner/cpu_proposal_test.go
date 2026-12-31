package owner

import (
	"reflect"
	"strings"
	"testing"
	"time"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/cpureader"
	"github.com/neondatabase/autoscaling/pkg/dsga/policy"
	"github.com/neondatabase/autoscaling/pkg/dsga/runtimeselection"
	core "k8s.io/api/core/v1"
	"k8s.io/apimachinery/pkg/api/resource"
	"k8s.io/apimachinery/pkg/types"
)

// 只构造合同输入。独立两次创建选择和授权中的档位，避免共享底层数组。
func proposalIntent() runtimeselection.CPUIntent {
	return runtimeselection.CPUIntent{
		ProjectID: "project", BranchID: "branch", EndpointID: "endpoint", EndpointVersion: 8, OperationID: "op",
		Mode: runtimeselection.CPUAutomatic, AutomaticConfirmed: true,
		MinimumMillicores: 375, MaximumMillicores: 1000, StepMillicores: 125,
		QualifiedMillicores: []uint32{375, 625, 1000}, IssuedAtUnix: 100, ExpiresAtUnix: 200,
	}
}

func proposalRunner() runnercpu.Identity {
	return runnercpu.Identity{VMUID: "vm-uid", ComputeInstanceID: "compute-id", Incarnation: strings.Repeat("a", 32),
		RunnerPodUID: "pod-uid", RunnerBootID: strings.Repeat("3", 32), NodeUID: "node-uid"}
}

func applyProposalSelection(t *testing.T, c *cpuProposalContext, e *cpuProposalEvidence) {
	t.Helper()
	s := c.selection
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	c.applied = runtimeselection.Status{State: "applied", AppliedGeneration: s.Generation, DesiredGeneration: s.Generation,
		AppliedSHA256: s.Digest(), DesiredSHA256: s.Digest()}
	c.scope = cpuScope{instance: s.Instance, epoch: 4, generation: s.Generation, digest: s.Digest()}
	e.scope = c.scope
}

func evaluateProposalSignal(t *testing.T, c *cpuProposalContext, e *cpuProposalEvidence) {
	t.Helper()
	c.window = e.before
	signal, err := c.window.Evaluate(c.config, e.interval)
	if err != nil {
		t.Fatal(err)
	}
	e.signal = signal
	e.windowPeak = signal.UpperMillicores
}

func proposalInput(t *testing.T, use uint32, usageUS uint64) (time.Time, cpuProposalContext, cpuProposalEvidence) {
	t.Helper()
	now := time.Unix(150, 0)
	intent := proposalIntent()
	s := runtimeselection.Selection{
		Namespace: "compute", Name: "vm", ProtocolVersion: runtimeselection.CPUIntentVersion, Generation: 7,
		Instance:    control.Instance{VMUID: "vm-uid", ComputeInstanceID: "compute-id", PGBootID: 3},
		Incarnation: strings.Repeat("a", 32), CPU: &intent,
		Qualification: budget.QualificationSource{Claim: budget.ObjectRef{Name: "memory", UID: "source"}, SHA256: strings.Repeat("b", 64)},
	}
	vm := &vmv1.VirtualMachine{}
	vm.UID, vm.Namespace, vm.Name = types.UID(s.Instance.VMUID), s.Namespace, s.Name
	vm.Generation, vm.ResourceVersion = 12, "rv"
	vm.Labels = map[string]string{"neon-control/project-id": "project", "neon-control/endpoint-id": "endpoint"}
	// DSGABootstrapHeld 仅检查注解标记。此处不构造或声称验证生产日志。
	vm.Annotations = map[string]string{control.ModeAnnotation: "1:" + s.Incarnation, control.JournalAnnotation: "marker-only"}
	vm.Status.Phase, vm.Status.PodName = vmv1.VmRunning, "runner"
	vm.Spec.DSGABootstrap = &vmv1.DSGABootstrap{ProtocolVersion: 1, RuntimeContractVersion: vmv1.RuntimeContractFixedCPU,
		VMUID: s.Instance.VMUID, Incarnation: s.Incarnation, ComputeInstanceID: s.Instance.ComputeInstanceID,
		ConfigSecretUID: "config-uid", Ready: true}
	mode := vmv1.CpuScalingModeSysfs
	vm.Spec.CpuScalingMode = &mode
	vm.Spec.Guest.CPUs = vmv1.CPUs{Min: 125, Use: vmv1.MilliCPU(use), Max: 1500}
	commit := *resource.NewMilliQuantity(1750, resource.DecimalSI)
	vm.Spec.PodResources = core.ResourceRequirements{Requests: core.ResourceList{core.ResourceCPU: commit}, Limits: core.ResourceList{core.ResourceCPU: commit}}
	c := cpuProposalContext{
		selection: s, vm: vm, sequence: 16, poll: 500 * time.Millisecond,
		authority: runtimeselection.CPUAuthority{Active: true, Instance: s.Instance, Intent: proposalIntent(),
			Runner: proposalRunner(), LedgerOrigin: strings.Repeat("4", 32)},
		config: cpureader.DemandConfig{SampleIntervalSeconds: 1, MaximumReadSeconds: 1, MaximumSampleGapSeconds: 5,
			GrowWindowSeconds: 2, ShrinkWindowSeconds: 3, CooldownSeconds: 4, GrowThresholdPermille: 800, ShrinkThresholdPermille: 200},
	}
	o := runnercpu.Observation{
		ProtocolVersion: runnercpu.ProtocolVersion, Scope: runnercpu.Scope, Identity: proposalRunner(),
		ObservationNonce: strings.Repeat("1", 32), ObservedBootTimeNS: uint64(30 * time.Second),
		NodeCommitment: runnercpu.NodeCommitment{ProtocolVersion: 1, Scope: runnercpu.NodeCommitmentScope,
			LedgerOrigin: strings.Repeat("4", 32), LedgerSequence: 5, NodeResourceVersion: "1", CommittedMillicores: 1900},
		Generation: vm.Generation, CgroupDevice: 1, CgroupInode: 2, QEMUPID: 42, QEMUStartTicks: 7,
		QuotaUS: uint64(use) * runnercpu.PeriodUS / 1000, PeriodUS: runnercpu.PeriodUS, Weight: 100,
		OnlineVCPUs: vmv1.MilliCPU(use).RoundedUp(), MaximumVCPUs: 2, MaximumMillicores: 1500,
		CommittedMillicores: 1750, TargetMillicores: use, Statistics: runnercpu.Statistics{Periods: 100},
	}
	e := cpuProposalEvidence{sequence: c.sequence, windowStart: now.Add(-3250 * time.Millisecond),
		started: now.Add(-250 * time.Millisecond), completed: now.Add(-time.Millisecond),
		interval: cpureader.UsageInterval{Current: o, ElapsedMin: 3 * time.Second, ElapsedMax: 3 * time.Second,
			UsageUS: usageUS, Statistics: runnercpu.Statistics{Periods: 30}}}
	applyProposalSelection(t, &c, &e)
	evaluateProposalSignal(t, &c, &e)
	return now, c, e
}

func TestCPUProposalAdjacentQualifiedOnly(t *testing.T) {
	for _, tc := range []struct{ use, load, want uint32 }{
		{375, 375, 625}, {625, 500, 1000}, {625, 125, 375}, {1000, 0, 625},
		{375, 0, 0}, {1000, 900, 0}, {625, 126, 0}, {625, 499, 0}, {500, 500, 0},
	} {
		now, c, e := proposalInput(t, tc.use, uint64(tc.load)*3000)
		digest, before, window := c.selection.Digest(), e, c.window
		original := c.vm.DeepCopy()
		got, ok := proposeCPU(now, c, e)
		if got != tc.want || ok != (tc.want != 0) {
			t.Fatalf("use=%d load=%d got=(%d,%t) want=%d", tc.use, tc.load, got, ok, tc.want)
		}
		if e != before || c.window != window || c.selection.Digest() != digest || !reflect.DeepEqual(c.vm, original) {
			t.Fatal("proposal changed evidence, selection or original CPU commitment")
		}
	}
}

func TestCPUProposalNoConsentOrStaleAuthority(t *testing.T) {
	for i, change := range []func(*cpuProposalContext){
		func(c *cpuProposalContext) { c.authority.Active = false },
		func(c *cpuProposalContext) { c.authority.Instance.PGBootID++ },
		func(c *cpuProposalContext) { c.authority.Intent.EndpointVersion++ },
		func(c *cpuProposalContext) { c.authority.Intent.QualifiedMillicores[1] = 500 },
		func(c *cpuProposalContext) { c.authority.Runner.RunnerPodUID = "replacement" },
		func(c *cpuProposalContext) { c.authority.LedgerOrigin = strings.Repeat("5", 32) },
		func(c *cpuProposalContext) { c.selection.CPU.AutomaticConfirmed = false },
		func(c *cpuProposalContext) { c.applied.State = "pending" },
		func(c *cpuProposalContext) { c.applied.DesiredGeneration++ },
		func(c *cpuProposalContext) { c.vm = nil },
		func(c *cpuProposalContext) { c.vm.Generation++ },
		func(c *cpuProposalContext) { c.vm.Spec.Guest.CPUs.Use = 375 },
		func(c *cpuProposalContext) { c.vm.Spec.PodResources.Limits = nil },
		func(c *cpuProposalContext) { c.vm.Labels["neon-control/endpoint-id"] = "other" },
	} {
		now, c, e := proposalInput(t, 625, 1_500_000)
		change(&c)
		if got, ok := proposeCPU(now, c, e); ok || got != 0 {
			t.Fatalf("accepted stale authority or runtime %d", i)
		}
	}
	for _, issued := range []control.Uint64{100, 146, 149, 151} {
		now, c, e := proposalInput(t, 625, 1_500_000)
		c.selection.CPU.IssuedAtUnix, c.authority.Intent.IssuedAtUnix = issued, issued
		if issued == 100 {
			c.selection.CPU.ExpiresAtUnix, c.authority.Intent.ExpiresAtUnix = 150, 150
		}
		if issued == 146 {
			// 完成时距签发已超过三秒，但前次请求在签发前已经开始。
			e.windowStart = time.Unix(146, 0).Add(-time.Nanosecond)
		}
		applyProposalSelection(t, &c, &e)
		if got, ok := proposeCPU(now, c, e); ok || got != 0 {
			t.Fatalf("accepted expired or premature evidence, issue=%d", issued)
		}
	}
}

func TestCPUProposalLeavesAutomaticMemoryAndFixedCPUAlone(t *testing.T) {
	now, c, e := proposalInput(t, 625, 1_500_000)
	c.selection.Automatic = &policy.Config{
		Targets:               []policy.Target{{VMMemoryBytes: 512 << 20, Buffers: 512}, {VMMemoryBytes: 1 << 30, Buffers: 1024}},
		SampleIntervalSeconds: 1, MaximumSampleGapSeconds: 5, GrowWindowSeconds: 2, ShrinkWindowSeconds: 4,
		CooldownSeconds: 6, RequestDeadlineSeconds: 120, ShrinkThresholdPermille: 200,
		GrowThresholdPermille: 800, EmergencyThresholdPermille: 950,
	}
	for _, intent := range []*runtimeselection.CPUIntent{c.selection.CPU, &c.authority.Intent} {
		intent.Mode, intent.AutomaticConfirmed = runtimeselection.CPUFixed, false
		intent.MinimumMillicores, intent.MaximumMillicores = 625, 625
		intent.QualifiedMillicores = []uint32{625}
	}
	applyProposalSelection(t, &c, &e)
	if got, ok := proposeCPU(now, c, e); ok || got != 0 {
		t.Fatal("fixed CPU changed with automatic memory")
	}
	c.selection.ProtocolVersion, c.selection.CPU = 1, nil
	applyProposalSelection(t, &c, &e)
	if got, ok := proposeCPU(now, c, e); ok || got != 0 {
		t.Fatal("legacy memory acquired CPU authority")
	}
}

func TestCPUProposalRequiresCurrentOwnerAndSameEvidence(t *testing.T) {
	for i, change := range []func(*cpuProposalContext, *cpuProposalEvidence){
		func(c *cpuProposalContext, e *cpuProposalEvidence) { c.scope.epoch++ },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { c.scope.epoch, e.scope.epoch = 0, 0 },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.scope.instance.PGBootID++ },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.scope.generation++ },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.scope.digest = "" },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { c.sequence++ },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { c.sequence, e.sequence = 0, 0 },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.windowStart = time.Time{} },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.windowStart = e.started.Add(time.Nanosecond) },
		func(c *cpuProposalContext, e *cpuProposalEvidence) {
			e.windowStart = e.completed.Add(-3*time.Second + time.Nanosecond)
		},
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.started = time.Time{} },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.completed = e.started },
		func(c *cpuProposalContext, e *cpuProposalEvidence) {
			e.started = e.completed.Add(-time.Second - time.Nanosecond)
		},
		func(c *cpuProposalContext, e *cpuProposalEvidence) {
			e.completed = e.completed.Add(2 * time.Millisecond)
		},
		func(c *cpuProposalContext, e *cpuProposalEvidence) { c.poll = 0 },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { c.config.CooldownSeconds = 0 },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { c.config.GrowThresholdPermille-- },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { c.window.ResetBaseline() },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.before = c.window },
		func(c *cpuProposalContext, e *cpuProposalEvidence) {
			e.interval.Current.ObservationNonce = strings.Repeat("2", 32)
		},
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.interval.Current.Pending = true },
		func(c *cpuProposalContext, e *cpuProposalEvidence) {
			e.interval.Current.NodeCommitment.LedgerSequence++
		},
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.interval.UsageUS++ },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.signal.Kind = cpureader.DemandLow },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.signal.WindowMillis++ },
		func(c *cpuProposalContext, e *cpuProposalEvidence) { e.signal.ObservationSHA256 = "" },
	} {
		now, c, e := proposalInput(t, 625, 1_500_000)
		change(&c, &e)
		if got, ok := proposeCPU(now, c, e); ok || got != 0 {
			t.Fatalf("accepted mismatched owner, window or evidence %d", i)
		}
	}
	_, c, e := proposalInput(t, 625, 1_500_000)
	deadline := e.started.Add(time.Duration(c.config.MaximumReadSeconds)*time.Second + c.poll)
	if got, ok := proposeCPU(deadline, c, e); !ok || got != 1000 {
		t.Fatal("lost the last fresh observation")
	}
	if got, ok := proposeCPU(deadline.Add(time.Nanosecond), c, e); ok || got != 0 {
		t.Fatal("accepted stale observation")
	}
}

func TestCPUProposalLowDemandRequiresSafeAdjacentQuota(t *testing.T) {
	for _, delta := range []runnercpu.Statistics{
		{Periods: 30, ThrottledPeriods: 1}, {Periods: 30, ThrottledUS: 1}, {Periods: 30, PressureSomeTotalUS: 1},
	} {
		now, c, e := proposalInput(t, 625, 0)
		e.interval.Statistics = delta
		e.interval.Current.Statistics = delta
		evaluateProposalSignal(t, &c, &e)
		if got, ok := proposeCPU(now, c, e); e.signal.Kind != cpureader.DemandHold || ok || got != 0 {
			t.Fatal("pressure or throttling treated as spare capacity")
		}
	}
	// 100m 在 625m 下确为低负载，降至 125m 会立即达到 800‰ 的升档阈值。
	now, c, e := proposalInput(t, 625, 300_000)
	for _, intent := range []*runtimeselection.CPUIntent{c.selection.CPU, &c.authority.Intent} {
		intent.MinimumMillicores, intent.QualifiedMillicores[0] = 125, 125
	}
	applyProposalSelection(t, &c, &e)
	if got, ok := proposeCPU(now, c, e); e.signal.Kind != cpureader.DemandLow || ok || got != 0 {
		t.Fatal("unsafe sparse downshift")
	}
}

func TestCPUProposalRejectsSupersededSignalDuringCooldown(t *testing.T) {
	now, c, e := proposalInput(t, 625, 1_500_000)
	if got, ok := proposeCPU(now, c, e); e.signal.CooldownRemainingMillis == 0 || !ok || got != 1000 {
		t.Fatal("triggering sample incorrectly discarded")
	}
	next := e
	next.before = c.window
	next.started, next.completed = e.started.Add(3*time.Second), e.completed.Add(3*time.Second)
	o := &next.interval.Current
	o.ObservationNonce = strings.Repeat("2", 32)
	o.ObservedBootTimeNS += uint64(3 * time.Second)
	o.Statistics.Periods += e.interval.Statistics.Periods
	evaluateProposalSignal(t, &c, &next)
	if got, ok := proposeCPU(now.Add(3*time.Second), c, next); next.signal.Reason != "cooldown" || ok || got != 0 {
		t.Fatal("repeated proposal during cooldown")
	}
	// 单独验证窗口已前进，即使只看旧读数自身的时间仍在有效期。
	if got, ok := proposeCPU(now, c, e); ok || got != 0 {
		t.Fatal("superseded signal survived window advance")
	}
}

func TestCPUProposalMonitorSeparatesDiagnostics(t *testing.T) {
	for _, usageUS := range []uint64{1_500_000, 300_000, 900_000} {
		now, c, e := proposalInput(t, 625, usageUS)
		reports := 0
		m := cpuMonitor{config: c.config, poll: c.poll, scope: c.scope, previous: &cpuPoint{started: e.windowStart}, observe: func(o CPUDemandObservation) {
			reports++
			if o.Signal == nil || *o.Signal != e.signal || o.ResetReason != "" {
				t.Fatal("missing original diagnostic signal")
			}
			// 诊断回调持有的指针不得与 Owner 提议共用。
			*o.Signal = cpureader.DemandSignal{}
		}}
		p := cpuPoint{scope: e.scope, sequence: e.sequence, generation: c.vm.Generation, started: e.started, completed: e.completed}
		got := m.evaluate(p, e.interval)
		if reports != 1 || m.window != c.window {
			t.Fatal("monitor failed to retain the evaluated window")
		}
		if e.signal.Kind == cpureader.DemandHold {
			if got != nil {
				t.Fatal("hold escaped the monitor")
			}
			continue
		}
		if got == nil || *got != e {
			t.Fatal("diagnostic callback changed proposal evidence")
		}
		c.window = m.window
		if _, ok := proposeCPU(now, c, *got); !ok {
			t.Fatal("original monitor evidence did not reach proposal")
		}
	}

}
