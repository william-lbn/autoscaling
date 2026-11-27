//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"golang.org/x/sys/unix"
)

const hostBackingGuestScope = "host-backing-origin-guest-source-v1"
const hostBackingGuestIntentFile = "host-backing-origin.intent.json"
const hostBackingGuestCompleteFile = "host-backing-origin.complete.json"

// 来源由固定channel实际消费，而非HTTP传入bool。原Host引用仍是非授权线值；
// 完整Host生命周期/未来Root控制写者必须在后继authority层另外持有其opaque来源。
type hostBackingGuestOriginIntent struct {
	ProtocolVersion uint32                                      `json:"protocol_version"`
	Scope           string                                      `json:"scope"`
	Host            bootprotocol.HostBackingOriginHostReference `json:"host"`
	InitialWAL      initialPrebootGuestWitnessKey               `json:"original_initial_wal"`
	Physical        PhysicalKernelObservation                   `json:"physical"`
	Region          guestMemoryMaximumObservation               `json:"region"`
	OriginalRoot    nativeBirthConsumer                         `json:"original_root"`
	MaximumBytes    uint64                                      `json:"maximum_bytes"`
}
type hostBackingGuestOriginCompletion struct {
	ProtocolVersion uint32                                 `json:"protocol_version"`
	Scope           string                                 `json:"scope"`
	IntentSHA256    string                                 `json:"intent_sha256"`
	Ack             bootprotocol.HostBackingOriginGuestAck `json:"ack"`
}

// 仅本Root真实capture或显式recover后持有。字段不导出、不可JSON反序列化成授权。
// 此对象只封原最大几何/历史，不封System/FS/所有角色的未来writer，不签normal。
type hostBackingGuestOriginSource struct {
	intent      hostBackingGuestOriginIntent
	complete    hostBackingGuestOriginCompletion
	currentRoot nativeBirthConsumer
	intentSHA   string
	completeSHA string
	journal     [2][3]uint64
	commit1     *hostBackingGuestCommitEvidence
}

// 前后真实读取原8WAL与固定ISO。运行期不调用initialPrebootFactsLocked的PGEmpty门，
// 不重放Kernel/Origin/PreSys准备，仅复用原KernelPrep的只读Observe和Physical.Match。
func (g *Guard) hostBackingGuestOriginCurrentLocked(ctx context.Context, s *lockedState, v hostBackingGuestOriginIntent) (guestMemoryMaximumObservation, error) {
	if g == nil || s == nil || ctx == nil || ctx.Err() != nil {
		return guestMemoryMaximumObservation{}, ErrUnknown
	}
	kernel, e := g.normalKernelPrepV2OriginalLocked(ctx, s)
	if e != nil {
		return guestMemoryMaximumObservation{}, e
	}
	return g.hostBackingGuestOriginCurrentMetadataLocked(ctx, s, v, kernel)
}

func captureHostBackingGuestOriginLocked(ctx context.Context, s *lockedState, g *Guard, prepared bootprotocol.InitialPrebootReceipt, moved bootprotocol.InitialMovableReceipt, done bootprotocol.InitialCompletion, host bootprotocol.HostBackingOriginHostReference) (*hostBackingGuestOriginSource, error) {
	if ctx == nil || ctx.Err() != nil || s == nil || s.dir == nil || s.lock == nil || g == nil || host.Validate() != nil || host.Prepared != prepared || host.Movable != moved || host.Completion != done || done.MatchReceipt(moved) != nil {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("memory source changed original initial channel"))
	}
	in, e := g.initialPrebootInputs(prepared.Challenge)
	if e != nil {
		return nil, e
	}
	if e = hostBackingGuestSelection(in); e != nil {
		return nil, e
	}
	if e = hostBackingGuestRejectNormalHistoryLocked(s); e != nil {
		return nil, e
	}
	actual, e := g.initialPrebootReceiptLocked(ctx, s, in, false)
	if e != nil || actual != prepared {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("memory capture needs original durable preparation"))
	}
	if _, exists, e := s.readPhysicalFile(hostBackingGuestIntentFile); e != nil || exists {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("memory origin exists; explicit original recovery required"))
	}
	if _, exists, e := s.readPhysicalFile(hostBackingGuestCompleteFile); e != nil || exists {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("orphan memory source completion"))
	}
	family, e := normalInitialWALFamilyForRequirements(in.requirements)
	if e != nil {
		return nil, e
	}
	w, e := initialPrebootGuestWitnessFamilyLocked(s, prepared.Challenge, family)
	if e != nil {
		return nil, e
	}
	root, e := nativeBirthCurrentConsumerIdentity()
	if e != nil {
		return nil, e
	}
	if root.InstanceNonce != moved.RootInstanceNonce {
		return nil, fmt.Errorf("memory capture current Root changed after original Movable receipt")
	}
	k, ok := g.kernel.(physicalOriginKernel)
	if !ok {
		return nil, fmt.Errorf("original memory physical backend absent")
	}
	physical, e := k.physicalOriginRead()
	if e != nil {
		return nil, e
	}
	region, e := readGuestMemoryMaximumForRequirements(prepared.GuestBootID, in.requirements)
	if e != nil {
		return nil, e
	}
	geom, e := bootprotocol.DecodeHostBackingGuestGeometry(host)
	if e != nil {
		return nil, e
	}
	maximum, e := compareGuestMaximumGeometry(region, uint64(geom.BaseBytes), uint64(geom.MaximumBytes), uint64(geom.DeviceAddress), uint64(geom.BackendBytes))
	if e != nil {
		return nil, e
	}
	v := hostBackingGuestOriginIntent{1, hostBackingGuestScope, host, w, physical, region, root, maximum}
	if _, e = g.hostBackingGuestOriginCurrentLocked(ctx, s, v); e != nil {
		return nil, e
	}
	raw, e := json.Marshal(v)
	if e != nil || len(raw) > 64<<10 {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("memory Guest origin exceeds bound"))
	}
	if e = s.createPhysicalFile(hostBackingGuestIntentFile, raw); e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	hostSHA, e := host.SHA256()
	if e != nil {
		return nil, e
	}
	ack := bootprotocol.HostBackingOriginGuestAck{ProtocolVersion: 1, Scope: bootprotocol.HostBackingOriginAckScope, HostReferenceSHA256: hostSHA, GuestSourceSHA256: physicalDigest(raw), GuestBootID: prepared.GuestBootID, RootInstanceNonce: root.InstanceNonce}
	if e = ack.MatchReference(host); e != nil {
		return nil, e
	}
	complete := hostBackingGuestOriginCompletion{1, hostBackingGuestScope, physicalDigest(raw), ack}
	cr, e := json.Marshal(complete)
	if e != nil {
		return nil, e
	}
	if e = s.createPhysicalFile(hostBackingGuestCompleteFile, cr); e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	if e = g.hostBackingGuestSyncSourceLocked(ctx, s, v, complete); e != nil {
		return nil, e
	}
	journal, e := hostBackingGuestJournalIdentity(s)
	if e != nil {
		return nil, e
	}
	return &hostBackingGuestOriginSource{intent: v, complete: complete, currentRoot: root, intentSHA: physicalDigest(raw), completeSHA: physicalDigest(cr), journal: journal}, nil
}

// 首次完成后来源nonce/Host引用不变。恢复只同步原8WAL及原source，不造新Origin；
// 即使PG已出现也按原历史/当前固定控制验证，不再要求初始PGEmpty。
func (g *Guard) recoverHostBackingGuestOriginLocked(ctx context.Context, s *lockedState) (*hostBackingGuestOriginSource, error) {
	if g == nil || s == nil || s.dir == nil || s.lock == nil || ctx == nil || ctx.Err() != nil {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("original memory recovery lock/context missing"))
	}
	if e := hostBackingGuestRejectNormalHistoryLocked(s); e != nil {
		return nil, e
	}
	var v hostBackingGuestOriginIntent
	var c hostBackingGuestOriginCompletion
	raw, exists, e := initialPrebootReadRecord(s, hostBackingGuestIntentFile, &v)
	if e != nil || !exists {
		return nil, errors.Join(ErrUnknown, e)
	}
	cr, exists, e := initialPrebootReadRecord(s, hostBackingGuestCompleteFile, &c)
	if e != nil || !exists {
		return nil, errors.Join(ErrUnknown, e)
	}
	if c.ProtocolVersion != 1 || c.Scope != hostBackingGuestScope || c.IntentSHA256 != physicalDigest(raw) || c.Ack.GuestSourceSHA256 != c.IntentSHA256 || c.Ack.MatchReference(v.Host) != nil || c.Ack.RootInstanceNonce != v.OriginalRoot.InstanceNonce {
		return nil, errors.Join(ErrUnknown, fmt.Errorf("original memory source completion differs"))
	}
	if e = g.hostBackingGuestSyncSourceLocked(ctx, s, v, c); e != nil {
		return nil, e
	}
	root, e := nativeBirthCurrentConsumerIdentity()
	if e != nil {
		return nil, e
	}
	journal, e := hostBackingGuestJournalIdentity(s)
	if e != nil {
		return nil, e
	}
	out := &hostBackingGuestOriginSource{intent: v, complete: c, currentRoot: root, intentSHA: physicalDigest(raw), completeSHA: physicalDigest(cr), journal: journal}
	if e = hostBackingGuestRecoverGuestCommit1Locked(ctx, s, g, out); e != nil {
		return nil, e
	}
	return out, nil
}
func (g *Guard) hostBackingGuestSyncSourceLocked(ctx context.Context, s *lockedState, v hostBackingGuestOriginIntent, c hostBackingGuestOriginCompletion) error {
	if _, e := g.hostBackingGuestOriginCurrentLocked(ctx, s, v); e != nil {
		return e
	}
	family, e := hostBackingGuestInitialWALFamilyForHost(v.Host)
	if e != nil {
		return e
	}
	initial, e := normalInitialWALFiles(family)
	if e != nil {
		return e
	}
	for _, n := range append(append([]string(nil), initial[:]...), hostBackingGuestIntentFile, hostBackingGuestCompleteFile) {
		if e := ctx.Err(); e != nil {
			return errors.Join(ErrUnknown, e)
		}
		if e := s.syncPhysicalFile(n); e != nil {
			return errors.Join(ErrUnknown, e)
		}
	}
	if e := s.dir.Sync(); e != nil {
		return errors.Join(ErrUnknown, e)
	}
	if _, e := g.hostBackingGuestOriginCurrentLocked(ctx, s, v); e != nil {
		return e
	}
	raw, e := json.Marshal(v)
	if e != nil {
		return e
	}
	cr, e := json.Marshal(c)
	if e != nil {
		return e
	}
	a, exists, e := s.readPhysicalFile(hostBackingGuestIntentFile)
	if e != nil || !exists || !bytes.Equal(a, raw) {
		return errors.Join(ErrUnknown, e, fmt.Errorf("memory source intent changed during sync"))
	}
	b, exists, e := s.readPhysicalFile(hostBackingGuestCompleteFile)
	if e != nil || !exists || !bytes.Equal(b, cr) {
		return errors.Join(ErrUnknown, e, fmt.Errorf("memory source complete changed during sync"))
	}
	return nil
}
func (o *hostBackingGuestOriginSource) recheckLocked(ctx context.Context, s *lockedState, g *Guard) error {
	if e := o.recheckOriginalLocked(ctx, s, g); e != nil {
		return e
	}
	in, e := g.initialPrebootInputs(o.intent.Host.Prepared.Challenge)
	if e != nil {
		return e
	}
	if in.requirements.MemoryOriginProtocolVersion() != 3 {
		return errors.Join(ErrUnknown, fmt.Errorf("Host backing source requires original selector3"))
	}
	return o.recheckCommit1Locked(s)
}
func (o *hostBackingGuestOriginSource) recheckOriginalLocked(ctx context.Context, s *lockedState, g *Guard) error {
	if o == nil || g == nil {
		return errors.Join(ErrUnknown, fmt.Errorf("opaque memory source absent"))
	}
	journal, e := hostBackingGuestJournalIdentity(s)
	if e != nil || journal != o.journal {
		return errors.Join(ErrUnknown, e, fmt.Errorf("memory source durable file identity changed"))
	}
	root, e := nativeBirthCurrentConsumerIdentity()
	if e != nil || root != o.currentRoot {
		return errors.Join(ErrUnknown, e, fmt.Errorf("memory source requires explicit current Root recovery"))
	}
	raw, exists, e := s.readPhysicalFile(hostBackingGuestIntentFile)
	if e != nil || !exists || physicalDigest(raw) != o.intentSHA {
		return errors.Join(ErrUnknown, e, fmt.Errorf("memory source original intent drift"))
	}
	cr, exists, e := s.readPhysicalFile(hostBackingGuestCompleteFile)
	if e != nil || !exists || physicalDigest(cr) != o.completeSHA {
		return errors.Join(ErrUnknown, e, fmt.Errorf("memory source original completion drift"))
	}
	_, e = g.hostBackingGuestOriginCurrentLocked(ctx, s, o.intent)
	return e
}

// 本Root成功sync后的两source inode也必须固定；同字节替换不能继承耐久见证。
func hostBackingGuestJournalIdentity(s *lockedState) ([2][3]uint64, error) {
	var out [2][3]uint64
	if s == nil || s.dir == nil || s.lock == nil {
		return out, ErrUnknown
	}
	for i, n := range []string{hostBackingGuestIntentFile, hostBackingGuestCompleteFile} {
		var st unix.Stat_t
		if e := unix.Fstatat(int(s.dir.Fd()), n, &st, unix.AT_SYMLINK_NOFOLLOW); e != nil {
			return out, e
		}
		if st.Mode&unix.S_IFMT != unix.S_IFREG || st.Mode&0077 != 0 || st.Uid != 0 || st.Size <= 0 || st.Size > 64<<10 {
			return out, ErrUnknown
		}
		out[i] = [3]uint64{st.Dev, st.Ino, uint64(st.Size)}
	}
	return out, nil
}

func hostBackingGuestSelection(in initialPrebootGuestInputs) error {
	family, e := normalInitialWALFamilyForRequirements(in.requirements)
	if e != nil || family != normalInitialWALFamilyKernelPrepV2 || in.requirements.ProtocolVersion() != 3 || in.requirements.MemoryOriginProtocolVersion() != 3 || !in.requirements.Enabled() || in.requirements.RuntimeDocumentSHA256() != physicalDigest(in.runtime) {
		return errors.Join(ErrUnknown, fmt.Errorf("original ISO did not explicitly select HostBackingOrigin1/selector3"))
	}
	return nil
}

// 同一Guest metadata kernel2/region2的真实读取；Host normal/huge上界不进入Mmax。
func (g *Guard) hostBackingGuestOriginCurrentMetadataLocked(ctx context.Context, state *lockedState, v hostBackingGuestOriginIntent, kernel normalKernelPreparationReferenceReader) (guestMemoryMaximumObservation, error) {
	var zero guestMemoryMaximumObservation
	fail := func(e error) (guestMemoryMaximumObservation, error) { return zero, errors.Join(ErrUnknown, e) }
	if g == nil || state == nil || state.dir == nil || state.lock == nil || ctx == nil || ctx.Err() != nil || kernel == nil || v.OriginalRoot.PID <= 1 || v.OriginalRoot.StartTicks == 0 || !physicalDigestValid(v.OriginalRoot.InstanceNonce) || v.ProtocolVersion != 1 || v.Scope != hostBackingGuestScope || v.Host.Validate() != nil || v.Physical.Validate() != nil || v.Region.validate() != nil {
		return fail(fmt.Errorf("metadata memory original source malformed"))
	}
	in, e := g.initialPrebootInputs(v.Host.Prepared.Challenge)
	if e != nil {
		return fail(e)
	}
	family, e := normalInitialWALFamilyForRequirements(in.requirements)
	if e != nil || family != normalInitialWALFamilyKernelPrepV2 || v.Host.GuestPhysicalProfileID != NormalSplitMetadataV1PhysicalKernelProfileID || in.requirements.MemoryOriginProtocolVersion() != 3 || v.Region.ProtocolVersion != 2 {
		return fail(errors.Join(e, fmt.Errorf("metadata memory explicit plan3/HostBacking1/region2 required")))
	}
	before, e := initialPrebootGuestWitnessFamilyLocked(state, v.Host.Prepared.Challenge, family)
	if e != nil || before != v.InitialWAL {
		return fail(errors.Join(e, fmt.Errorf("metadata memory original8 source changed")))
	}
	var aggregate initialPrebootGuestIntent
	var done initialPrebootGuestComplete
	if _, yes, e := initialPrebootReadRecord(state, initialPrebootGuestIntentName, &aggregate); e != nil || !yes {
		return fail(e)
	}
	if _, yes, e := initialPrebootReadRecord(state, initialPrebootGuestCompleteName, &done); e != nil || !yes {
		return fail(e)
	}
	prepared, e := initialPrebootOriginalReceipt(aggregate, done)
	if e != nil || prepared != v.Host.Prepared {
		return fail(errors.Join(e, fmt.Errorf("metadata memory original prepared receipt differs")))
	}
	sha, e := kernel.preparationReferenceLocked(ctx, state)
	if e != nil || sha != prepared.KernelPreparationSHA256 {
		return fail(errors.Join(e, fmt.Errorf("metadata memory original kernel2 reference changed")))
	}
	physical, ok := g.kernel.(physicalOriginKernel)
	if !ok {
		return fail(fmt.Errorf("metadata physical reader absent"))
	}
	now, e := physical.physicalOriginRead()
	if e != nil {
		return fail(e)
	}
	if e = v.Physical.Match(now); e != nil {
		return fail(e)
	}
	if now.Identity.GuestBootID != prepared.GuestBootID {
		return fail(fmt.Errorf("metadata memory boot drifted"))
	}
	one, e := readGuestMemoryMaximumMetadataComponent(now.Identity.GuestBootID)
	if e != nil {
		return fail(e)
	}
	if e = v.Region.match(one); e != nil {
		return fail(e)
	}
	two, e := readGuestMemoryMaximumMetadataComponent(now.Identity.GuestBootID)
	if e != nil {
		return fail(e)
	}
	if e = one.match(two); e != nil {
		return fail(e)
	}
	geometry, e := bootprotocol.DecodeHostBackingGuestGeometry(v.Host)
	if e != nil {
		return fail(e)
	}
	maximum, e := compareGuestMaximumGeometry(one, uint64(geometry.BaseBytes), uint64(geometry.MaximumBytes), uint64(geometry.DeviceAddress), uint64(geometry.BackendBytes))
	if e != nil || maximum != v.MaximumBytes {
		return fail(errors.Join(e, fmt.Errorf("metadata original Host/Guest maximum differs")))
	}
	after, e := initialPrebootGuestWitnessFamilyLocked(state, v.Host.Prepared.Challenge, family)
	if e != nil || after != before {
		return fail(errors.Join(e, fmt.Errorf("metadata original8 drifted during observe")))
	}
	return one, nil
}

// 来源协议独立，初始kernel2/8WAL身份保持；本函数只选择历史文件，不授预算。
func hostBackingGuestInitialWALFamilyForHost(v bootprotocol.HostBackingOriginHostReference) (string, error) {
	if e := v.Validate(); e != nil {
		return "", e
	}
	return normalInitialWALFamilyForProfileBuild(v.GuestPhysicalProfileID, v.Prepared.Challenge.KernelBuildSHA256)
}
func hostBackingGuestRejectNormalHistoryLocked(s *lockedState) error {
	if s == nil || s.dir == nil || s.lock == nil {
		return ErrUnknown
	}
	for _, n := range normalMemoryConfirmedFiles() {
		if _, exists, e := s.readPhysicalFile(n); e != nil || exists {
			return errors.Join(ErrUnknown, e, fmt.Errorf("normal memory history cannot be adopted as Host backing origin"))
		}
	}
	return nil
}
func normalMemoryRejectHostBackingHistoryLocked(s *lockedState) error {
	if s == nil || s.dir == nil || s.lock == nil {
		return ErrUnknown
	}
	for _, n := range hostBackingGuestConfirmedFiles() {
		if _, exists, e := s.readPhysicalFile(n); e != nil || exists {
			return errors.Join(ErrUnknown, e, fmt.Errorf("Host backing history cannot be adopted as normal memory origin"))
		}
	}
	return nil
}
