package qualificationissuer

import (
	"context"
	"encoding/json"
	"fmt"
	"reflect"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootstrap"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/localcontrol"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"k8s.io/apimachinery/pkg/api/resource"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
)

const compactReportVersion = 5
const compactReportScope = "neon-dsga-original-compact-kubernetes-budget-v1"

func compactGuestArtifactSHA(a resourceguard.CompactGuestQualification) (string, error) {
	raw, err := json.Marshal(a)
	if err != nil || len(raw) > resourceguard.MaxGuestQualificationArtifactBytes {
		return "", fmt.Errorf("original Compact Guest proof exceeds existing bound")
	}
	return SHA256(raw), nil
}

func compactQualifiedTarget(a resourceguard.CompactGuestQualification, source resourceguard.SourceConfig,
	memory control.Uint64, intents []QualifiedIntent) (budget.QualifiedTarget, error) {
	var zero budget.QualifiedTarget
	l := a.Guest.ConfirmedLimits
	if source.CompactBoot == nil || memory != source.CompactBoot.MemoryBytes || len(intents) != 1 ||
		intents[0].VMMemoryBytes != memory ||
		(intents[0].NormalMemoryMaxBytes != 0 && intents[0].NormalMemoryMaxBytes != l.MemoryMaxBytes) ||
		!reflect.DeepEqual(l, source.Limits) {
		return zero, fmt.Errorf("compact qualification needs one exact originally enforced fixed target")
	}
	total, err := l.TotalUpperBytes()
	if err != nil || total > a.Guest.UsableMemoryBytes || a.Guest.UsableMemoryBytes > uint64(memory) ||
		a.MinimumNormalBytes == 0 || a.MinimumNormalBytes > l.MemoryMaxBytes || a.Outside.TotalBytes > l.OutsideUpperBytes {
		return zero, fmt.Errorf("compact qualification original budget exceeds actual usable memory")
	}
	o := a.Outside
	system := o.SystemBytes + o.KernelAndInitialRootBytes
	transition := o.ConditionalOccupiedBytes + o.CPUStockPaidBytes
	minimumSafety := o.CompactionFreeReserveBytes + o.PCPFreeReserveBytes + o.WatermarkFreeReserveBytes
	if system < o.SystemBytes || transition == 0 || transition < o.ConditionalOccupiedBytes ||
		minimumSafety < o.CompactionFreeReserveBytes || minimumSafety < o.PCPFreeReserveBytes || minimumSafety < o.WatermarkFreeReserveBytes ||
		o.SystemBytes != l.SystemMemoryMaxBytes || system > l.OutsideUpperBytes ||
		transition >= l.OutsideUpperBytes-system || minimumSafety > l.OutsideUpperBytes-system-transition {
		return zero, fmt.Errorf("compact qualification exact Outside allocation differs")
	}
	return budget.QualifiedTarget{VMMemoryBytes: memory, GuestUsableMemoryBytes: control.Uint64(a.Guest.UsableMemoryBytes),
		Limits: l, SystemOutsidePGBytes: system, TransitionBytes: transition, SafetyBytes: l.OutsideUpperBytes - system - transition}, nil
}

func matchCompactRunner(view resourceguard.View, runtime []byte, birth vmguard.Birth, ref budget.ObjectRef, pub vmguard.Publication) error {
	a := view.CompactGuestQualification
	if a == nil || view.Validate() != nil || view.GuestQualificationUnavailable != nil || view.Birth == nil ||
		view.ArrayAuthorityProtocolVersion != 1 || view.NormalQuotaProtocolVersion != 0 ||
		birth.InitialMode == nil || !birth.InitialMode.FixedMemory || pub.InitialBootstrap == nil ||
		pub.State == nil || pub.State.Pending != nil || pub.Actual == nil ||
		pub.Actual.RequestedBytes != birth.Identity.MinimumBytes || pub.Actual.ActualBytes != birth.Identity.MaximumBytes {
		return fmt.Errorf("complete original Compact Runner and workload Root required")
	}
	mem, cpus, cpuMax, proof, err := pub.InitialBootstrap.InspectCompactOriginal(birth, ref)
	if err != nil {
		return err
	}
	return a.MatchOriginal(view, runtime, proof.Physical.Challenge, mem, cpus, cpuMax, proof.Physical, proof.Root)
}

func (c *Collector) gatherCompact(ctx context.Context, vm *vmv1.VirtualMachine, model journal.Model,
	discovered localcontrol.OwnerBinding, view resourceguard.View) (Report, Bundle, error) {
	var report Report
	var bundle Bundle
	b := c.config.Binding
	a := view.CompactGuestQualification
	if c.config.ProtocolVersion == 3 || c.config.PreviousQualification != nil || a == nil || view.Validate() != nil ||
		model.PGInstance == nil || model.PGInstance.PGBootID == 0 || discovered.Instance.PGBootID != model.PGInstance.PGBootID ||
		discovered.Instance.ComputeInstanceID != a.Guest.Identity.ComputeInstanceID || discovered.OwnerEpoch != model.Owner.Epoch ||
		model.ResourceIdentity == nil || *model.ResourceIdentity != a.Guest.Identity || a.Guest.Identity.VMUID != string(b.VMUID) ||
		a.Incarnation != b.Incarnation || model.Active != nil || model.ServiceClosure != nil {
		return report, bundle, fmt.Errorf("original actual Compact Root/PG/Owner binding unavailable")
	}
	secret, err := c.core.Secrets(b.Namespace).Get(ctx, b.Name+"-config", metav1.GetOptions{})
	if err != nil {
		return report, bundle, err
	}
	if bootstrap.CheckReady(vm, secret, false) != nil || string(secret.UID) != a.ConfigSecretUID ||
		SHA256(secret.Data[resourceguard.ResourceSecretKey]) != a.ResourceSourceSHA256 {
		return report, bundle, fmt.Errorf("Compact root proof differs from immutable original resource")
	}
	runtime, err := bootstrap.RuntimeForObservation(vm, secret)
	if err != nil {
		return report, bundle, err
	}
	source, err := runtime.Source()
	if err != nil || source.CompactBoot == nil {
		return report, bundle, fmt.Errorf("Compact original runtime was not selected")
	}
	runtimeRaw, err := json.Marshal(runtime)
	if err != nil || SHA256(runtimeRaw) != a.RuntimeSHA256 {
		return report, bundle, fmt.Errorf("Compact original runtime changed")
	}
	lease, err := c.coord.Leases(b.Namespace).Get(ctx, journal.LeaseName(b), metav1.GetOptions{})
	if err != nil {
		return report, bundle, err
	}
	checker, err := vmguard.NewReader(c.core, b, string(lease.UID))
	if err != nil {
		return report, bundle, err
	}
	birth, birthRef, pub, err := checker.Inspect(ctx, nil, model.Owner)
	if err != nil {
		return report, bundle, err
	}
	if err := matchCompactRunner(view, runtimeRaw, birth, birthRef, pub); err != nil {
		return report, bundle, err
	}
	if vm.Status.MemorySize == nil {
		return report, bundle, fmt.Errorf("Compact actual VM memory unavailable")
	}
	current, exact := vm.Status.MemorySize.AsInt64()
	if !exact || current <= 0 || control.Uint64(current) != pub.Actual.ActualBytes ||
		birth.Identity.NodeUID != c.config.NodeUID || vm.Status.Node != c.config.NodeName {
		return report, bundle, fmt.Errorf("Compact original VM/Host actual differs")
	}
	target, err := compactQualifiedTarget(*a, source, control.Uint64(current), c.config.Targets)
	if err != nil {
		return report, bundle, err
	}
	node, err := c.core.Nodes().Get(ctx, c.config.NodeName, metav1.GetOptions{})
	if err != nil {
		return report, bundle, err
	}
	var ledger hostguard.Model
	if string(node.UID) != c.config.NodeUID || json.Unmarshal([]byte(node.Annotations[hostguard.LedgerAnnotation]), &ledger) != nil ||
		ledger.Profile == nil || ledger.Profile.CPUAccountingVersion != hostguard.CPUAccountingVersion {
		return report, bundle, fmt.Errorf("Compact original CPU-accounted Host missing")
	}
	placement, err := ledger.Placement(birth.Identity.RunnerPodUID)
	if err != nil || placement.CPUAccountingVersion != hostguard.CPUAccountingVersion ||
		placement.CommittedCPUMillicores < control.Uint64(source.CompactBoot.CPUMillicores) {
		return report, bundle, fmt.Errorf("Compact original Host CPU placement insufficient")
	}
	if err := pub.InitialBootstrap.MatchCompactHost(birth, birthRef, ledger); err != nil {
		return report, bundle, err
	}
	capacity, capExact := node.Status.Capacity.Memory().AsInt64()
	allocatable, allocExact := node.Status.Allocatable.Memory().AsInt64()
	cpu, cpuExact := compactExactHostMillicores(*node.Status.Capacity.Cpu())
	allocCPU, allocCPUExact := compactExactHostMillicores(*node.Status.Allocatable.Cpu())
	profileSHA, err := hostguard.ProfileSHA256(*ledger.Profile)
	if err != nil || !cpuExact || !allocCPUExact || !capExact || !allocExact || capacity <= 0 || allocatable <= 0 {
		return report, bundle, fmt.Errorf("Compact exact Host memory/CPU capacity unavailable")
	}
	policy := hostguard.KubernetesBudgetPolicy{ProtocolVersion: 2, Scope: hostguard.KubernetesBudgetScope,
		NodeName: node.Name, NodeUID: string(node.UID), CapacityBytes: control.Uint64(capacity), AllocatableBytes: control.Uint64(allocatable),
		SystemReservationBytes: ledger.OutsideBytes, ProfileSHA256: profileSHA,
		CapacityCPUMillicores: control.Uint64(cpu), AllocatableCPUMillicores: control.Uint64(allocCPU)}
	if err := policy.Inspect(node, *ledger.Profile, ledger.OutsideBytes); err != nil {
		return report, bundle, err
	}
	identityRaw, err := json.Marshal(birth.Identity)
	if err != nil {
		return report, bundle, err
	}
	artifactSHA, err := compactGuestArtifactSHA(*a)
	if err != nil {
		return report, bundle, err
	}
	linux, err := json.Marshal(struct {
		ProtocolVersion uint32                                  `json:"protocol_version"`
		Scope           string                                  `json:"scope"`
		Artifact        resourceguard.CompactGuestQualification `json:"artifact"`
		Birth           vmguard.Birth                           `json:"runner_birth"`
		Publication     vmguard.Publication                     `json:"runner_publication"`
	}{1, compactReportScope, *a, birth, pub})
	if err != nil || len(linux) > MaxArtifactBytes {
		return report, bundle, fmt.Errorf("original Compact Linux artifact exceeds bound")
	}
	continuous, err := json.Marshal(struct {
		Policy  hostguard.KubernetesBudgetPolicy        `json:"host_kubernetes_budget"`
		Outside resourceguard.GuestQualificationOutside `json:"required_outside"`
		Target  budget.QualifiedTarget                  `json:"target"`
	}{policy, a.Outside, target})
	if err != nil || len(continuous) > MaxArtifactBytes {
		return report, bundle, fmt.Errorf("original Compact continuous artifact exceeds bound")
	}
	qualification := budget.PlatformQualification{ProtocolVersion: 1, Identity: a.Guest.Identity, Incarnation: b.Incarnation,
		ReportID: "k8s-compact-" + SHA256([]byte(SHA256(linux) + SHA256(continuous)))[:40], RootBootstrapSHA256: a.Bootstrap.ResourceBootstrapSHA,
		RunnerBirth: birthRef, RunnerIdentitySHA256: SHA256(identityRaw), RunnerPodName: vm.Status.PodName,
		RunnerPodUID: birth.Identity.RunnerPodUID, RunnerRestartCount: vm.Status.RestartCount, NodeName: node.Name, NodeUID: string(node.UID),
		HoldUntilExplicitSettlement: true, Targets: []budget.QualifiedTarget{target}}
	report = Report{ProtocolVersion: compactReportVersion, Scope: compactReportScope, Qualification: qualification,
		ConfigSecretUID: string(secret.UID), ResourceSourceSHA256: a.ResourceSourceSHA256,
		LinuxArtifactSHA256: SHA256(linux), ContinuousArtifactSHA256: SHA256(continuous), GuestArtifactSHA256: artifactSHA,
		HostBinding: ledger.Binding, HostProfileSHA256: profileSHA, HostSystemBytes: ledger.OutsideBytes, HostKubernetesBudget: &policy}
	if err := report.Validate(); err != nil {
		return Report{}, bundle, err
	}
	reportRaw, err := json.Marshal(report)
	if err != nil || len(reportRaw) > MaxReportBytes {
		return Report{}, bundle, fmt.Errorf("original Compact report exceeds bound")
	}
	return report, Bundle{Report: reportRaw, LinuxArtifact: linux, ContinuousArtifact: continuous}, nil
}

func compactExactHostMillicores(q resource.Quantity) (uint64, bool) {
	m := q.MilliValue()
	return uint64(m), m > 0 && q.Cmp(*resource.NewMilliQuantity(m, resource.DecimalSI)) == 0
}
