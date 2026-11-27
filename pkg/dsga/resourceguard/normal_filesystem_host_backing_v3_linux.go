//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"sync"
)

const normalFilesystemOriginScopeV3 = "original-normal-filesystem-origin-v3"

// 只是已校验FS内的共同Guest历史投影，不是来源工厂或可从JSON认领的能力。
// 两种typed引用保持各自协议/文件：不把HostBacking1封装成normal memory2。
type normalFilesystemGuestMemoryBinding struct {
	OriginalRoot          nativeBirthConsumer
	GuestBootID           string
	RuntimeDocumentSHA256 string
	ResourceSourceSHA256  string
	InitialWALFamily      string
	InitialWAL            initialPrebootGuestWitnessKey
}

func normalFilesystemHostBackingReferenceValid(in normalFilesystemOriginIntent) error {
	if in.ProtocolVersion != 3 || in.Scope != normalFilesystemOriginScopeV3 || in.Memory != nil || in.HostBackingMemory == nil {
		return errors.Join(ErrUnknown, fmt.Errorf("filesystem3 requires only original Host backing memory"))
	}
	m := *in.HostBackingMemory
	if _, e := m.referenceSHA256(); e != nil {
		return e
	}
	if m.InitialWALFamily != normalInitialWALFamilyKernelPrepV2 || m.OriginalRoot != in.System.RootConsumer || m.GuestBootID != in.System.GuestBootID || m.RuntimeDocumentSHA256 != in.System.RuntimeDocumentSHA256 || m.InitialWAL.Device != in.StateDevice || m.InitialWAL.Inode != in.StateInode || m.InitialWAL.LockDevice != in.LockDevice || m.InitialWAL.LockInode != in.LockInode || m.InitialWAL.SHA256 != in.InitialPrefixSHA256 {
		return errors.Join(ErrUnknown, fmt.Errorf("filesystem3 changed original Root/boot/runtime/initial8"))
	}
	return nil
}
func normalFilesystemGuestMemoryBindingFromIntent(in normalFilesystemOriginIntent) (normalFilesystemGuestMemoryBinding, error) {
	var out normalFilesystemGuestMemoryBinding
	if e := normalFilesystemValidateMemoryReference(in); e != nil {
		return out, e
	}
	switch in.ProtocolVersion {
	case 2:
		m := *in.Memory
		out = normalFilesystemGuestMemoryBinding{m.OriginalRoot, m.GuestBootID, m.RuntimeDocumentSHA256, m.ResourceSourceSHA256, m.InitialWALFamily, m.InitialWAL}
	case 3:
		m := *in.HostBackingMemory
		out = normalFilesystemGuestMemoryBinding{m.OriginalRoot, m.GuestBootID, m.RuntimeDocumentSHA256, m.ResourceSourceSHA256, m.InitialWALFamily, m.InitialWAL}
	default:
		return out, errors.Join(ErrUnknown, fmt.Errorf("filesystem memory binding needs explicit versioned original source"))
	}
	return out, nil
}
func normalFilesystemInitialFamilyFromIntentMemory(in normalFilesystemOriginIntent) (string, error) {
	if in.ProtocolVersion == 3 {
		m, e := normalFilesystemGuestMemoryBindingFromIntent(in)
		if e != nil {
			return "", e
		}
		return m.InitialWALFamily, nil
	}
	return normalFilesystemInitialFamilyFromMemory(in.Memory)
}
func (g *Guard) captureHostBackingFilesystemMemoryLocked(ctx context.Context, s *lockedState, in initialPrebootGuestIntent, system normalSystemLifecycleBinding, prefix initialPrebootGuestWitnessKey) (*hostBackingGuestOriginConfirmedReference, error) {
	inputs, e := g.initialPrebootInputs(in.Challenge)
	if e != nil {
		return nil, e
	}
	if inputs.requirements.MemoryOriginProtocolVersion() != 3 {
		return nil, nil
	}
	source, e := g.hostBackingGuestOriginalConfirmedSourceLocked(ctx, s)
	if e != nil {
		return nil, e
	}
	ref, e := source.confirmedReferenceLocked(ctx, s, g)
	if e != nil {
		return nil, e
	}
	if ref.OriginalRoot != system.RootConsumer || ref.InitialWAL != prefix || ref.GuestBootID != system.GuestBootID || ref.RuntimeDocumentSHA256 != system.RuntimeDocumentSHA256 || ref.ResourceSourceSHA256 != in.Challenge.ResourceSHA256 {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("filesystem3 capture requires same original opaque Host backing source"))
	}
	return &ref, nil
}
func hostBackingGuestBrokerCurrentLocked(ctx context.Context, g *Guard, state *lockedState, in hostBackingGuestOriginIntent, kernel *normalKernelPrepV2BrokerConsumerSource) (guestMemoryMaximumObservation, error) {
	if g == nil || kernel == nil {
		return guestMemoryMaximumObservation{}, errors.Join(ErrUnknown, fmt.Errorf("Host backing R2 requires original independent Kernel2 consumer"))
	}
	return g.hostBackingGuestOriginCurrentMetadataLocked(ctx, state, in, kernel)
}

type hostBackingGuestBrokerConsumerSource struct {
	g          *Guard
	filesystem *normalFilesystemOriginSource
	proof      *normalSystemRoleBrokerExecProof
	intent     hostBackingGuestOriginIntent
	reference  hostBackingGuestOriginConfirmedReference
	kernel     *normalKernelPrepV2BrokerConsumerSource
	witness    hostBackingGuestBrokerConsumerWitness
}
type hostBackingGuestBrokerConsumerWitness struct {
	Guard      *Guard
	Consumer   nativeBirthConsumer
	Filesystem normalFilesystemOriginReference
	Memory     hostBackingGuestOriginConfirmedReference
	KernelSHA  string
}

var hostBackingGuestBrokerConsumerWitnesses sync.Map

func (g *Guard) bindHostBackingGuestBrokerConsumerLocked(ctx context.Context, s *lockedState, filesystem *normalFilesystemOriginSource, proof *normalSystemRoleBrokerExecProof) (*hostBackingGuestBrokerConsumerSource, error) {
	fail := func(e error) (*hostBackingGuestBrokerConsumerSource, error) { return nil, errors.Join(ErrUnknown, e) }
	if g == nil || ctx == nil || ctx.Err() != nil || s == nil || filesystem == nil || proof == nil || filesystem.g != g || os.Getuid() != 0 || os.Geteuid() != 0 {
		return fail(fmt.Errorf("original broker memory typed context absent"))
	}
	ref, e := filesystem.referenceLocked(ctx, s)
	if e != nil {
		return fail(e)
	}
	in := filesystem.intent
	if in.ProtocolVersion != 3 || in.HostBackingMemory == nil || normalFilesystemValidateMemoryReference(in) != nil || normalFilesystemValidateReferenceVersion(ref) != nil {
		return fail(fmt.Errorf("original broker memory requires filesystem3"))
	}
	task, e := proof.originalTaskForFilesystemLocked(ctx, s, filesystem.system)
	if e != nil {
		return fail(e)
	}
	defer task.close()
	current, e := nativeBirthCurrentConsumerIdentity()
	if e != nil || current != filesystem.current || current == in.System.RootConsumer || task.source.PID != current.PID || task.source.StartTicks != uint64(current.StartTicks) || proof.transfer.Origin.Parent.RootConsumer != in.System.RootConsumer || proof.transfer.Origin.Filesystem != ref {
		return fail(fmt.Errorf("original broker memory R1/R2 producer pair differs"))
	}
	if e = hostBackingGuestObserveConfirmedReferenceLocked(s, *in.HostBackingMemory); e != nil {
		return fail(e)
	}
	var original hostBackingGuestOriginIntent
	if _, exists, err := initialPrebootReadRecord(s, hostBackingGuestIntentFile, &original); err != nil || !exists {
		return fail(errors.Join(fmt.Errorf("original memory intent absent"), err))
	}
	if _, e = hostBackingGuestBrokerCurrentLocked(ctx, g, s, original, filesystem.kernelConsumer); e != nil {
		return fail(e)
	}
	// 显式当前Root消费同步；观察器不调用本工厂，也不重新要求原R1仍存活/PGEmpty。
	before := *in.HostBackingMemory
	initial, e := normalInitialWALFiles(before.InitialWALFamily)
	if e != nil {
		return fail(e)
	}
	names := append([]string(nil), initial[:]...)
	for _, name := range hostBackingGuestConfirmedFiles() {
		names = append(names, name)
	}
	for _, name := range names {
		if e = ctx.Err(); e != nil {
			return fail(e)
		}
		if e = s.syncPhysicalFile(name); e != nil {
			return fail(e)
		}
	}
	if e = hostBackingGuestObserveConfirmedReferenceLocked(s, before); e != nil {
		return fail(e)
	}
	if _, e = hostBackingGuestBrokerCurrentLocked(ctx, g, s, original, filesystem.kernelConsumer); e != nil {
		return fail(e)
	}
	after, e := filesystem.referenceLocked(ctx, s)
	if e != nil || after != ref {
		return fail(errors.Join(fmt.Errorf("original filesystem changed during memory consumption"), e))
	}
	kernelSHA := ""
	if before.InitialWALFamily == normalInitialWALFamilyKernelPrepV2 {
		if filesystem.kernelConsumer == nil {
			return fail(fmt.Errorf("memory2 requires original independent Kernel2 R2 consumer"))
		}
		ref, e := filesystem.kernelConsumer.referenceLocked(ctx, s)
		if e != nil {
			return fail(e)
		}
		kernelSHA, e = ref.referenceSHA256()
		if e != nil {
			return fail(e)
		}
	}
	out := &hostBackingGuestBrokerConsumerSource{g: g, filesystem: filesystem, proof: proof, intent: original, reference: before, kernel: filesystem.kernelConsumer}
	out.witness = hostBackingGuestBrokerConsumerWitness{Guard: g, Consumer: current, Filesystem: ref, Memory: before, KernelSHA: kernelSHA}
	hostBackingGuestBrokerConsumerWitnesses.Store(out, out.witness)
	return out, nil
}

// 旧调用者仍保持A→完整proof→B的原顺序与错误边界。
func (o *hostBackingGuestBrokerConsumerSource) recheckLocked(ctx context.Context, s *lockedState, g *Guard) error {
	if _, e := o.recheckPreludeLocked(ctx, s, g); e != nil {
		return e
	}
	task, e := o.proof.originalTaskForFilesystemLocked(ctx, s, o.filesystem.system)
	if e != nil {
		return errors.Join(ErrUnknown, e)
	}
	defer task.close()
	_, e = o.recheckMemoryCurrentLocked(ctx, s, g)
	return e
}

func (o *hostBackingGuestBrokerConsumerSource) recheckPreludeLocked(ctx context.Context, s *lockedState, g *Guard) (normalFilesystemOriginReference, error) {
	if o == nil || g == nil || o.g != g || o.filesystem == nil || o.proof == nil {
		return normalFilesystemOriginReference{}, ErrUnknown
	}
	witness, ok := hostBackingGuestBrokerConsumerWitnesses.Load(o)
	if !ok || witness != o.witness {
		return normalFilesystemOriginReference{}, ErrUnknown
	}
	current, e := nativeBirthCurrentConsumerIdentity()
	if e != nil || current != o.witness.Consumer {
		return normalFilesystemOriginReference{}, errors.Join(ErrUnknown, e)
	}
	// 同resource锁→FS/proof/task锁，绝不回调broker.mu或execMu。
	ref, e := o.filesystem.referenceLocked(ctx, s)
	if e != nil || ref != o.witness.Filesystem {
		return normalFilesystemOriginReference{}, errors.Join(ErrUnknown, e, fmt.Errorf("original broker memory filesystem changed"))
	}
	return ref, nil
}

func (o *hostBackingGuestBrokerConsumerSource) recheckMemoryCurrentLocked(ctx context.Context, s *lockedState, g *Guard) (normalKernelPrepV2HandoffReference, error) {
	var originalKernel normalKernelPrepV2HandoffReference
	if e := hostBackingGuestObserveConfirmedReferenceLocked(s, o.reference); e != nil {
		return originalKernel, e
	}
	if o.reference.InitialWALFamily == normalInitialWALFamilyKernelPrepV2 {
		if o.kernel == nil {
			return originalKernel, ErrUnknown
		}
		ref, e := o.kernel.referenceLocked(ctx, s)
		if e != nil {
			return originalKernel, e
		}
		originalKernel = ref
		h, e := ref.referenceSHA256()
		if e != nil || h != o.witness.KernelSHA {
			return originalKernel, errors.Join(ErrUnknown, e)
		}
	}
	_, e := hostBackingGuestBrokerCurrentLocked(ctx, g, s, o.intent, o.kernel)
	return originalKernel, e
}

// 仅一次stock证明栈的本地移交。不得存入source字段/registry/JSON/WAL或下一次调用。
// task是本次最后完整proof实际产生的自有pin，唯一消费方负责close。
type hostBackingGuestBrokerStockObservation struct {
	source              *hostBackingGuestBrokerConsumerSource
	guard               *Guard
	filesystem          *normalFilesystemOriginSource
	proof               *normalSystemRoleBrokerExecProof
	kernel              *normalKernelPrepV2BrokerConsumerSource
	filesystemReference normalFilesystemOriginReference
	kernelReference     normalKernelPrepV2HandoffReference
	memoryReference     hostBackingGuestOriginConfirmedReference
	task                *normalSystemOriginalTask
}

// stock-only A→B→最后完整proof；B内第二kernel、Initial8与物理/region前后双读不省。
func (o *hostBackingGuestBrokerConsumerSource) stockObservationLocked(ctx context.Context, s *lockedState, g *Guard) (hostBackingGuestBrokerStockObservation, error) {
	var zero hostBackingGuestBrokerStockObservation
	if o == nil || ctx == nil || ctx.Err() != nil || s == nil || o.reference.InitialWALFamily != normalInitialWALFamilyKernelPrepV2 || o.kernel == nil {
		return zero, ErrUnknown
	}
	filesystem, e := o.recheckPreludeLocked(ctx, s, g)
	if e != nil {
		return zero, e
	}
	kernel, e := o.recheckMemoryCurrentLocked(ctx, s, g)
	if e != nil {
		return zero, e
	}
	task, e := o.proof.originalTaskForFilesystemLocked(ctx, s, o.filesystem.system)
	if e != nil {
		if task != nil {
			task.close()
		}
		return zero, errors.Join(ErrUnknown, e)
	}
	good := false
	defer func() {
		if !good && task != nil {
			task.close()
		}
	}()
	if task == nil {
		return zero, ErrUnknown
	}
	if e = o.stockSourcesLive(ctx); e != nil {
		return zero, e
	}
	task.mu.Lock()
	if task.closed || task.pidfd < 0 {
		e = ErrUnknown
	} else {
		e = arrayRegistryPIDFDAlive(task.pidfd)
	}
	task.mu.Unlock()
	if e != nil {
		return zero, e
	}
	out := hostBackingGuestBrokerStockObservation{o, g, o.filesystem, o.proof, o.kernel, filesystem, kernel, o.reference, task}
	good = true
	return out, nil
}

// 仅cheap生命周期门；不把历史引用当当前来源，不签Source。锁各自短持，绝不并持。
func (o *hostBackingGuestBrokerConsumerSource) stockSourcesLive(ctx context.Context) error {
	if o == nil || ctx == nil || ctx.Err() != nil || o.g == nil || o.filesystem == nil || o.proof == nil || o.kernel == nil {
		return ErrUnknown
	}
	witness, ok := hostBackingGuestBrokerConsumerWitnesses.Load(o)
	if !ok || witness != o.witness || o.witness.Guard != o.g || o.witness.Memory != o.reference {
		return ErrUnknown
	}
	o.filesystem.mu.Lock()
	filesystemClosed := o.filesystem.closed || o.filesystem.g != o.g || o.filesystem.hostBackingMemoryConsumer != o || o.filesystem.kernelConsumer != o.kernel
	system := o.filesystem.system
	o.filesystem.mu.Unlock()
	o.proof.mu.Lock()
	proofClosed := o.proof.closed || o.proof.system != system
	o.proof.mu.Unlock()
	o.kernel.mu.Lock()
	kernelClosed := o.kernel.closed || o.kernel.g != o.g
	o.kernel.mu.Unlock()
	witness, ok = hostBackingGuestBrokerConsumerWitnesses.Load(o)
	if filesystemClosed || proofClosed || kernelClosed || !ok || witness != o.witness || ctx.Err() != nil {
		return ErrUnknown
	}
	return nil
}

func (o *hostBackingGuestBrokerConsumerSource) requireContinuousQualification() error {
	return errors.Join(ErrUnknown, fmt.Errorf("memory broker handoff alone cannot qualify continuous writers, PG or normal decrease"))
}
