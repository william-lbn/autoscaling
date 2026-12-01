//go:build linux

package vmguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"golang.org/x/sys/unix"
	metav1 "k8s.io/apimachinery/pkg/apis/meta/v1"
	"os"
	"reflect"
	"time"
)

// 本数据只记录本次原producer的原事实；反序列化不构造下方私有能力。
type hostBackingLiveCapture struct {
	QMP          bootprotocol.NormalMemoryQMPInputs `json:"qmp"`
	RAMBlockJSON json.RawMessage                    `json:"ramblock_json"`
	RAMBlocks    hostbacking.RAMBlockBindings       `json:"ramblocks"`
	Backing      hostbacking.Observation            `json:"backing"`
	Kernel       hostbacking.KernelFacts            `json:"kernel"`
}
type hostBackingHostCapture struct {
	ProtocolVersion uint32                  `json:"protocol_version"`
	Scope           string                  `json:"scope"`
	InitialSource   initialBootSource       `json:"initial_source"`
	LaunchSHA256    string                  `json:"launch_sha256"`
	Launch          hostBackingLaunchRecord `json:"launch"`
	InitialWAL      [8]string               `json:"initial_wal"`
	InitialFiles    [8][3]uint64            `json:"initial_files"`
	Directory       [4]uint64               `json:"directory"`
	Hardware        initialBootHardware     `json:"hardware"`
	First           hostBackingLiveCapture  `json:"first"`
	Second          hostBackingLiveCapture  `json:"second"`
}

// 同原Start/Wait对象、processGuard和engine flock；无JSON/HTTP恢复构造器。
type hostBackingHostOriginSource struct {
	reference bootprotocol.HostBackingOriginHostReference
	record    hostBackingHostCapture
	rawSHA    string
	source    initialBootSource
	process   *initialBootProcess
	owner     *linuxInitialLifecycle
	launch    *hostBackingLaunch
	runtime   []byte
	proof     InitialBootstrapPublication
	files     [4][3]uint64 // 原launch、完整source、ref9、ack10；均原inode见证
	ack       *bootprotocol.HostBackingOriginGuestAck
	commit    *hostBackingHostCommitEvidence
}

// 新来源与normal0/1/2封闭分派；全资产Derive来源，绝不只放宽旧normal decoder。
func hostBackingHostPlan(raw []byte, source initialBootSource) (resourceguard.RuntimeBootRequirements, error) {
	var none resourceguard.RuntimeBootRequirements
	if source.ProtocolVersion != 3 || !digestValid(source.HostBackingLaunchSHA256) || initialBootSHA(raw) != source.RuntimeSHA256 {
		return none, fmt.Errorf("original explicit Host Source3 runtime missing")
	}
	assets, err := resourceguard.RenderRuntimePolicyAssets(raw)
	if err != nil {
		return none, err
	}
	assets[resourceguard.RuntimeResourceAssetName] = bytes.Clone(raw)
	plan, err := resourceguard.DeriveRuntimeBootRequirements(raw, assets)
	if err != nil {
		return none, err
	}
	if !plan.Enabled() || plan.ProtocolVersion() != 3 || plan.MemoryOriginProtocolVersion() != 3 || plan.ProfileID() != bootprotocol.NormalMemoryOriginMetadataProfileID || plan.KernelPreparationProtocolVersion() != 2 || plan.InitialWALFamily() != "initial8-kernel-prep-userns-v2" || plan.KernelBuildReference().KernelArtifactSHA256 != bootprotocol.NormalMemoryOriginMetadataKernelSHA256 || plan.KernelBuildReference().KernelArtifactSHA256 != source.KernelBuildSHA256 || plan.ResourceSourceSHA256() != source.ResourceSHA256 {
		return none, fmt.Errorf("original full runtime did not select independent Host origin3")
	}
	return plan, nil
}
func initialMemoryOriginSelection(raw []byte, source initialBootSource) (uint32, error) {
	if source.ProtocolVersion == 3 {
		plan, err := hostBackingHostPlan(raw, source)
		if err != nil {
			return 0, err
		}
		return plan.MemoryOriginProtocolVersion(), nil
	}
	return normalMemoryHostSelection(raw, source)
}

// 运行期只核原固定包，不再要求pre-PG pristine。合法Use/CPUtarget/TargetRevision
// 变化不是Host新授权；最大包、实际Pod硬限/原Lease/Node来源从不随它们变化。
func (h *hostBackingLaunch) recheckCurrentHold(ctx context.Context, l *linuxInitialLifecycle) error {
	if h == nil || h.owner != l || h.launch == nil || l == nil || l.r == nil {
		return ErrUnknown
	}
	ctx, cancel := context.WithTimeout(ctx, 10*time.Second)
	defer cancel()
	r := l.r
	source, _, err := l.sourceAndProcessLocked()
	if err != nil {
		return err
	}
	first, err := r.authorize(ctx)
	if err != nil {
		return err
	}
	snap, err := r.store.Load(ctx)
	if err != nil {
		return err
	}
	vm := snap.VirtualMachine()
	if vm.UID != r.store.Binding().VMUID || vm.Namespace != r.store.Binding().Namespace || vm.Name != r.store.Binding().Name || vm.Generation < h.budget.VMGeneration || vm.DeletionTimestamp != nil || vm.Spec.DSGABootstrap == nil || vm.Spec.DSGABootstrap.RuntimeContractVersion != vmv1.RuntimeContractHostHuge {
		return fmt.Errorf("original Host runtime VM changed")
	}
	if snap.State().Migration != nil || snap.State().RuntimeBinding != nil {
		return fmt.Errorf("Host birth source cannot authorize a migration/rebound target")
	}
	frozen, current := h.launch.FrozenVMSpec.DeepCopy(), vm.Spec.DeepCopy()
	frozen.Guest.MemorySlots.Use = current.Guest.MemorySlots.Use
	frozen.Guest.CPUs.Use = current.Guest.CPUs.Use
	frozen.TargetRevision = current.TargetRevision
	if !reflect.DeepEqual(frozen, current) {
		return fmt.Errorf("original immutable Host envelope or VM ABI changed")
	}
	node, err := r.core.Nodes().Get(ctx, r.node, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if string(node.UID) != r.birth.Identity.NodeUID {
		return ErrUnknown
	}
	pod, err := hostguard.ReadResourceVerifiedPod(ctx, r.core, vm.Namespace, r.pod)
	if err != nil {
		return err
	}
	if err = originalPod(pod, r.store.Binding(), r.pod, r.birth.Identity.RunnerPodUID, r.node); err != nil {
		return err
	}
	if _, err = hostguard.PodMemoryFloor(node, pod); err != nil {
		return err
	}
	if err = hostguard.InspectInitialVM(node, r.store.Binding(), r.pod, r.birth.Identity.RunnerPodUID, r.birth.Identity.MinimumBytes); err != nil {
		return err
	}
	var host hostguard.Model
	if err = json.Unmarshal([]byte(node.Annotations[hostguard.LedgerAnnotation]), &host); err != nil {
		return err
	}
	if host.ProtocolVersion != 12 || host.Binding != h.budget.HostBinding || host.Origin != h.budget.HostOrigin || host.Sequence < h.budget.HostLedgerSequence || host.Profile == nil || host.Profile.ID != source.HostProfile {
		return fmt.Errorf("original Node12 Host origin/maximum hold changed")
	}
	placement, err := host.Placement(r.birth.Identity.RunnerPodUID)
	if err != nil {
		return err
	}
	original := h.launch.Placement
	original.MemoryBytes = placement.MemoryBytes
	original.Settled = placement.Settled
	original.Barrier = placement.Barrier
	if !reflect.DeepEqual(original, placement) {
		return fmt.Errorf("original Node Host/CPU fixed package changed")
	}
	lease, err := r.coord.Leases(host.Binding.Namespace).Get(ctx, host.Binding.LeaseName, metav1.GetOptions{})
	if err != nil {
		return err
	}
	if lease.UID != host.Binding.LeaseUID || lease.ResourceVersion == "" || lease.DeletionTimestamp != nil || lease.Annotations[hostguard.LeaseAnnotation] != hostguard.LeaseMarker(host.Binding) || len(lease.OwnerReferences) != 1 {
		return fmt.Errorf("original Node Host Lease changed")
	}
	owner := lease.OwnerReferences[0]
	if owner.APIVersion != "v1" || owner.Kind != "Node" || owner.Name != host.Binding.NodeName || owner.UID != host.Binding.NodeUID || owner.Controller == nil || !*owner.Controller {
		return fmt.Errorf("original Node Host Lease owner changed")
	}
	last, err := r.authorize(ctx)
	if err != nil {
		return err
	}
	if first.Owner != last.Owner || first.LeaseUID != last.LeaseUID || first.LeaseUID != h.budget.LeaseUID || snap.State().Owner != first.Owner {
		return fmt.Errorf("original VM Owner changed during Host hold read")
	}
	return nil
}

// 实读的硬限与原最大包逐轴交叉核；current与rsvd可重叠，绝不相加。
// 此函数仍不证明平台未来写者/全集群调度域资格，KernelFacts.Qualified永远false。
func hostBackingCaptureBounds(h *hostBackingLaunch, v hostBackingLiveCapture) error {
	if h == nil || h.launch == nil || v.Kernel.Validate() != nil || v.Backing.Geometry != h.budget.Geometry || v.Kernel.QEMUPID != uint32(v.Backing.QEMUPID) || v.Kernel.QEMUStartTicks != v.Backing.QEMUStartTicks || v.Kernel.CgroupDevice != h.groupDevice || v.Kernel.CgroupInode != h.groupInode {
		return fmt.Errorf("original Host backing/cgroup identity differs")
	}
	k := v.Kernel
	g := h.budget.Geometry
	if k.MemoryHugetlbAccountingOption || k.MemoryMaximum.Unlimited || k.MemoryMaximum.Bytes != h.budget.RunnerNormalMemoryBytes || k.MemoryCurrentBytes > k.MemoryMaximum.Bytes || k.SwapMaximum.Unlimited || k.SwapMaximum.Bytes != 0 || k.SwapCurrentBytes != 0 {
		return fmt.Errorf("original independent normal Host hardlimit/accounting differs")
	}
	found := false
	for _, p := range k.Pools {
		if p.SurplusPages != 0 || p.OvercommitPages != 0 || p.ReservedPages > p.FreePages {
			return fmt.Errorf("Host pool surplus/overcommit/reservation is not qualified")
		}
		if p.PageSizeBytes == g.PageSizeBytes {
			found = true
			if p.Maximum.Unlimited || p.ReservationMaximum.Unlimited || p.Maximum.Bytes != g.MaximumBytes || p.ReservationMaximum.Bytes != g.MaximumBytes || p.CurrentBytes > g.MaximumBytes || p.ReservationCurrentBytes > g.MaximumBytes || p.CurrentBytes < g.BaseBytes {
				return fmt.Errorf("original selected Host Huge hardlimit differs")
			}
		}
		if p.PageSizeBytes != g.PageSizeBytes && (p.Maximum.Unlimited || p.ReservationMaximum.Unlimited || p.Maximum.Bytes != 0 || p.ReservationMaximum.Bytes != 0 || p.CurrentBytes != 0 || p.ReservationCurrentBytes != 0) {
			return fmt.Errorf("original unselected Host hstate is not explicitly bounded")
		}
	}
	if !found {
		return fmt.Errorf("original selected Host hstate missing")
	}
	return nil
}
func (h *hostBackingLaunch) capture(ctx context.Context, l *linuxInitialLifecycle, p *initialBootProcess, source initialBootSource, c *qmpConnection) (hostBackingLiveCapture, error) {
	var out hostBackingLiveCapture
	in, err := initialBootGeometryReadContext(ctx, l.q, c)
	if err != nil {
		return out, err
	}
	out.QMP = normalMemoryNeutralInputs(in)
	raw, err := initialQMPCommand(ctx, l.q, c, "x-query-ramblock", nil)
	if err != nil {
		return out, err
	}
	out.RAMBlockJSON = bytes.Clone(raw)
	blocks, err := hostbacking.DecodeRAMBlocks(raw)
	if err != nil {
		return out, err
	}
	original := func(check func(int, uint64) error) error {
		if err := p.alive(); err != nil {
			return err
		}
		if err := h.checkGroup(os.Getpid(), p.pid); err != nil {
			return err
		}
		return errors.Join(check(p.pid, p.start), p.alive(), h.checkGroup(os.Getpid(), p.pid))
	}
	out.RAMBlocks, err = h.backing.MatchRAMBlocks(original, blocks)
	if err != nil {
		return out, err
	}
	backing, kernel, err := h.observe(ctx, l, p)
	if err != nil {
		return out, err
	}
	out.Backing = *backing
	out.Kernel = *kernel
	if err = p.checkPeer(c, source); err != nil {
		return out, err
	}
	return out, hostBackingCaptureBounds(h, out)
}
func hostBackingSameMaximum(a, b bootprotocol.HostBackingGuestGeometry) bool {
	return a.BaseBytes == b.BaseBytes && a.BackendBytes == b.BackendBytes && a.MaximumBytes == b.MaximumBytes && a.DeviceAddress == b.DeviceAddress && a.QEMUVersion == b.QEMUVersion
}
func hostBackingRefObjects(v hostBackingLiveCapture) []bootprotocol.HostBackingBackend {
	out := make([]bootprotocol.HostBackingBackend, 0, 2)
	for i, f := range []hostbacking.FileIdentity{v.Backing.BaseFile, v.Backing.VirtioFile} {
		role, id, block := "base", "dsga-host-base", v.RAMBlocks.Base
		if i == 1 {
			role, id, block = "virtio", "vmem0", v.RAMBlocks.Virtio
		}
		out = append(out, bootprotocol.HostBackingBackend{Role: role, BackendID: id, RegionID: block.RegionID, LogicalGuestBytes: f.SizeBytes, PageSizeBytes: f.PageSizeBytes, FileSpanBytes: f.SizeBytes, OffsetBytes: 0, MappingBytes: block.MaximumBytes, Device: f.Device, Inode: f.Inode, Seals: f.Seals})
	}
	return out
}
func captureHostBackingHostOriginLocked(ctx context.Context, s *lockedState, l *linuxInitialLifecycle, proof *InitialBootstrapPublication) (*hostBackingHostOriginSource, error) {
	if ctx == nil || ctx.Err() != nil || l == nil || l.r == nil || l.q == nil || proof == nil {
		return nil, ErrUnknown
	}
	if err := validateInitialLifecyclePublication(l.r.birth, l.r.engine.binding, *proof); err != nil {
		return nil, err
	}
	source, p, err := l.sourceAndProcessLocked()
	if err != nil {
		return nil, err
	}
	plan, err := hostBackingHostPlan(l.config.RuntimeJSON, source)
	if err != nil {
		return nil, err
	}
	l.mu.Lock()
	h := l.hostBacking
	l.mu.Unlock()
	if h == nil || h.owner != l {
		return nil, ErrUnknown
	}
	if err = h.recheckLaunchLocked(s, source); err != nil {
		return nil, err
	}
	if err = h.recheckCurrentHold(ctx, l); err != nil {
		return nil, err
	}
	wal, dir, err := normalMemoryHostWAL(s, proof)
	if err != nil {
		return nil, err
	}
	ids, err := normalMemoryHostWALFileIDs(s, wal)
	if err != nil {
		return nil, err
	}
	es, err := initialBootRead(s)
	if err != nil || len(es) != 8 || es[7].Source != source {
		return nil, fmt.Errorf("original initial8 Source3 differs: %v", err)
	}
	var evidence initialBootCompleteEvidence
	var base struct {
		Geometry originalMemoryGeometry `json:"geometry"`
		Hardware initialBootHardware    `json:"hardware"`
	}
	if err = json.Unmarshal(es[7].Evidence, &evidence); err != nil {
		return nil, err
	}
	if err = json.Unmarshal(es[1].Evidence, &base); err != nil {
		return nil, err
	}
	hardware, err := readInitialBootHardware(ctx, l.q, p, source)
	if err != nil {
		return nil, err
	}
	if hardware != base.Hardware {
		return nil, fmt.Errorf("original Host hardware changed")
	}
	c, err := l.q.connect(ctx)
	if err != nil {
		return nil, err
	}
	defer c.close()
	if err = p.checkPeer(c, source); err != nil {
		return nil, err
	}
	first, err := h.capture(ctx, l, p, source, c)
	if err != nil {
		return nil, err
	}
	second, err := h.capture(ctx, l, p, source, c)
	if err != nil {
		return nil, err
	}
	c.close()
	// H绑定原初始Source S与pre-Start L，不能令H==S或回写原Source。
	record := hostBackingHostCapture{1, "original-host-backing-live-capture-v1", source, h.launchSHA, *h.launch, wal, ids, dir, hardware, first, second}
	body := initialBootCanonical(record)
	hostSHA := initialBootSHA(body)
	ref := bootprotocol.HostBackingOriginHostReference{ProtocolVersion: 1, Scope: bootprotocol.HostBackingOriginScope, GuestPhysicalProfileID: plan.ProfileID(), Prepared: evidence.Preboot, Movable: evidence.Movable, Completion: proof.Completion, Process: bootprotocol.NormalMemoryQEMUReference{PID: uint32(p.pid), StartTicks: p.start, ExecutableDevice: source.QEMUDevice, ExecutableInode: source.QEMUInode, ExecutableSHA256: source.QEMUSHA256, CommandSHA256: source.CommandSHA256, LaunchNonce: source.LaunchNonce}, MaximumVCPUs: hardware.MaximumVCPUs, HardwareSHA256: initialBootSHA(initialBootCanonical(hardware)), QMP: first.QMP, Backing: bootprotocol.HostBackingOriginBacking{ProtocolVersion: 1, Kind: "hugetlb-fixed-max", HostSourceSHA256: hostSHA, PolicySHA256: initialBootSHA(initialBootCanonical(h.launch.FrozenVMSpec.DSGABootstrap.HostMemoryBacking)), NodeClaimSHA256: initialBootSHA(initialBootCanonical(h.launch.Budget)), BirthSHA256: initialBootSHA(initialBootCanonical(l.r.birth)), KernelFactsSHA256: initialBootSHA(initialBootCanonical(first.Kernel)), CgroupBindingSHA256: initialBootSHA(initialBootCanonical([]uint64{h.groupDevice, h.groupInode})), Backends: hostBackingRefObjects(first)}}
	one, err := bootprotocol.DecodeHostBackingGuestGeometry(ref)
	if err != nil {
		return nil, err
	}
	next := ref
	next.QMP = second.QMP
	next.Backing.Backends = hostBackingRefObjects(second)
	two, err := bootprotocol.DecodeHostBackingGuestGeometry(next)
	if err != nil || !hostBackingSameMaximum(one, two) || one != two || !reflect.DeepEqual(ref.Backing.Backends, next.Backing.Backends) {
		return nil, fmt.Errorf("original Host initial logical or physical geometry is unstable: %v", err)
	}
	if base.Geometry.BaseBytes != one.BaseBytes || base.Geometry.BackendBytes != one.BackendBytes || base.Geometry.MaximumBytes != one.MaximumBytes || base.Geometry.DeviceAddress != one.DeviceAddress || base.Geometry.QEMUVersion != one.QEMUVersion {
		return nil, fmt.Errorf("Host initial8 logical maximum changed")
	}
	after, ad, err := normalMemoryHostWAL(s, proof)
	if err != nil || after != wal || ad != dir {
		return nil, fmt.Errorf("original Host initial8 changed across capture: %v", err)
	}
	if err = h.recheckCurrentHold(ctx, l); err != nil {
		return nil, err
	}
	if err = hostBackingWriteOnce(s, hostBackingSourceFile, body); err != nil {
		return nil, err
	}
	if err = hostBackingWriteOnce(s, hostBackingReferenceFile, initialBootCanonical(ref)); err != nil {
		return nil, err
	}
	cloned := *proof
	cloned.CompletedEntryJSON = bytes.Clone(proof.CompletedEntryJSON)
	out := &hostBackingHostOriginSource{reference: ref, record: record, rawSHA: hostSHA, source: source, process: p, owner: l, launch: h, runtime: bytes.Clone(l.config.RuntimeJSON), proof: cloned}
	out.files[0] = h.launchFile
	for i, n := range []string{hostBackingSourceFile, hostBackingReferenceFile} {
		raw := body
		if i == 1 {
			raw = initialBootCanonical(ref)
		}
		out.files[i+1], err = hostBackingFileIdentity(s, n, raw)
		if err != nil {
			return nil, err
		}
	}
	return out, nil
}

func (o *hostBackingHostOriginSource) recheckOriginalLocked(ctx context.Context, s *lockedState, ack bool) error {
	if ctx == nil || ctx.Err() != nil || o == nil || o.owner == nil || o.process == nil || o.launch == nil || o.reference.Validate() != nil || !bytes.Equal(o.runtime, o.owner.config.RuntimeJSON) {
		return ErrUnknown
	}
	if _, err := hostBackingHostPlan(o.runtime, o.source); err != nil {
		return err
	}
	source, p, err := o.owner.sourceAndProcessLocked()
	if err != nil || source != o.source || p != o.process {
		return fmt.Errorf("original Host process changed: %v", err)
	}
	if err = o.launch.recheckLaunchLocked(s, source); err != nil {
		return err
	}
	if err = o.launch.recheckCurrentHold(ctx, o.owner); err != nil {
		return err
	}
	body := initialBootCanonical(o.record)
	if initialBootSHA(body) != o.rawSHA || o.rawSHA != o.reference.Backing.HostSourceSHA256 {
		return ErrUnknown
	}
	for i, n := range []string{hostBackingLaunchFile, hostBackingSourceFile, hostBackingReferenceFile, hostBackingAckFile} {
		var raw []byte
		switch i {
		case 0:
			raw = initialBootCanonical(*o.launch.launch)
		case 1:
			raw = body
		case 2:
			raw = initialBootCanonical(o.reference)
		case 3:
			if !ack {
				continue
			}
			if o.ack == nil || o.ack.MatchReference(o.reference) != nil {
				return ErrUnknown
			}
			raw = initialBootCanonical(*o.ack)
		}
		id, err := hostBackingFileIdentity(s, n, raw)
		if err != nil || id != o.files[i] {
			return fmt.Errorf("original Host source inode/bytes changed: %v", err)
		}
	}
	w, d, err := normalMemoryHostWAL(s, &o.proof)
	if err != nil || w != o.record.InitialWAL || d != o.record.Directory {
		return ErrUnknown
	}
	ids, err := normalMemoryHostWALFileIDs(s, w)
	if err != nil || ids != o.record.InitialFiles {
		return ErrUnknown
	}
	c, err := o.owner.q.connect(ctx)
	if err != nil {
		return err
	}
	defer c.close()
	if err = p.checkPeer(c, source); err != nil {
		return err
	}
	live, err := o.launch.capture(ctx, o.owner, p, source, c)
	if err != nil {
		return err
	}
	c.close()
	ref := o.reference
	ref.QMP = live.QMP
	ref.Backing.Backends = hostBackingRefObjects(live)
	// Ref9的Validate要求原出生minimum，运行期实际Use可合法变化；此处用原严格
	// Source3几何解码，只比较冻结最大值，绝不用变化target改写原Ref9。
	in := memoryGeometryInputs{Version: live.QMP.Version, Machine: live.QMP.Machine, Devices: live.QMP.Devices, Summary: live.QMP.Summary, Backends: live.QMP.Backends, BackendSize: live.QMP.BackendSize}
	now, err := initialGeometryForSource(source, in)
	if err != nil {
		return err
	}
	original, err := bootprotocol.DecodeHostBackingGuestGeometry(o.reference)
	if err != nil {
		return err
	}
	if now.BaseBytes != original.BaseBytes || now.BackendBytes != original.BackendBytes || now.MaximumBytes != original.MaximumBytes || now.DeviceAddress != original.DeviceAddress || now.QEMUVersion != original.QEMUVersion || !reflect.DeepEqual(ref.Backing.Backends, o.reference.Backing.Backends) {
		return fmt.Errorf("original Host frozen logical/physical maximum changed")
	}
	hardware, err := readInitialBootHardware(ctx, o.owner.q, p, source)
	if err != nil {
		return err
	}
	if hardware != o.record.Hardware {
		return fmt.Errorf("original Host CPU/machine hardware changed")
	}
	return o.launch.recheckCurrentHold(ctx, o.owner)
}

// native Read/Set调用者已持原processGuard与engine flock；只读取原固定文件。
// s.lock在native适配中可为空，不补建锁。原initial完整文件和directory仍核原inode。
func (o *hostBackingHostOriginSource) recheckLocalLocked(s *lockedState) error {
	if o == nil || s == nil || s.dir == nil || o.owner == nil || o.launch == nil || o.ack == nil || o.reference.Validate() != nil || o.ack.MatchReference(o.reference) != nil {
		return ErrUnknown
	}
	var ds, ls unix.Stat_t
	if unix.Fstat(int(s.dir.Fd()), &ds) != nil || ds.Dev != o.record.Directory[0] || ds.Ino != o.record.Directory[1] {
		return ErrUnknown
	}
	if s.lock != nil {
		if unix.Fstat(int(s.lock.Fd()), &ls) != nil || ls.Dev != o.record.Directory[2] || ls.Ino != o.record.Directory[3] {
			return ErrUnknown
		}
	}
	if err := o.launch.recheckLaunchLocked(s, o.source); err != nil {
		return err
	}
	raw := initialBootCanonical(o.record)
	if initialBootSHA(raw) != o.rawSHA || o.rawSHA != o.reference.Backing.HostSourceSHA256 {
		return ErrUnknown
	}
	for i, n := range []string{hostBackingLaunchFile, hostBackingSourceFile, hostBackingReferenceFile, hostBackingAckFile} {
		var body []byte
		switch i {
		case 0:
			body = initialBootCanonical(*o.launch.launch)
		case 1:
			body = raw
		case 2:
			body = initialBootCanonical(o.reference)
		case 3:
			body = initialBootCanonical(*o.ack)
		}
		id, err := hostBackingFileIdentity(s, n, body)
		if err != nil || id != o.files[i] {
			return fmt.Errorf("original Host ready source changed: %v", err)
		}
	}
	for i := range initialBootStages {
		body, err := initialBootReadFile(s, initialBootFile(i))
		if err != nil || initialBootSHA(body) != o.record.InitialWAL[i] {
			return ErrUnknown
		}
		id, err := normalMemoryHostFileIdentity(s, initialBootFile(i), body)
		if err != nil || id != o.record.InitialFiles[i] {
			return ErrUnknown
		}
	}
	return o.recheckCommitLocked(s)
}
func (l *linuxInitialLifecycle) hostBackingRuntimeGate(ctx context.Context) error {
	l.mu.Lock()
	o, source := l.hostOrigin, l.source
	l.mu.Unlock()
	if source == nil {
		return ErrUnknown
	}
	if source.ProtocolVersion != 3 {
		if o != nil {
			return ErrUnknown
		}
		return nil
	}
	if o == nil || o.owner != l || o.launch == nil || o.source != *source {
		return ErrUnknown
	}
	if err := o.launch.recheckCurrentHold(ctx, l); err != nil {
		return err
	}
	p := o.process
	if err := p.alive(); err != nil {
		return err
	}
	c, err := l.q.connect(ctx)
	if err != nil {
		return err
	}
	defer c.close()
	if err = p.checkPeer(c, *source); err != nil {
		return err
	}
	live, err := o.launch.capture(ctx, l, p, *source, c)
	if err != nil {
		return err
	}
	c.close()
	in := memoryGeometryInputs{Version: live.QMP.Version, Machine: live.QMP.Machine, Devices: live.QMP.Devices, Summary: live.QMP.Summary, Backends: live.QMP.Backends, BackendSize: live.QMP.BackendSize}
	now, err := initialGeometryForSource(*source, in)
	if err != nil {
		return err
	}
	original, err := bootprotocol.DecodeHostBackingGuestGeometry(o.reference)
	if err != nil {
		return err
	}
	if now.BaseBytes != original.BaseBytes || now.BackendBytes != original.BackendBytes || now.MaximumBytes != original.MaximumBytes || now.DeviceAddress != original.DeviceAddress || now.QEMUVersion != original.QEMUVersion || !reflect.DeepEqual(hostBackingRefObjects(live), o.reference.Backing.Backends) {
		return fmt.Errorf("original live Host backing maximum changed")
	}
	hardware, err := readInitialBootHardware(ctx, l.q, p, *source)
	if err != nil {
		return err
	}
	if hardware != o.record.Hardware {
		return fmt.Errorf("original live Host hardware changed")
	}
	return o.launch.recheckCurrentHold(ctx, l)
}
