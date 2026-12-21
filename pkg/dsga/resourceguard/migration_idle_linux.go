//go:build linux

package resourceguard

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
)

type migrationIdleArrayStamp struct {
	RegistrySHA, NativePolicySHA, ResourceSourceSHA string
	PGBoot, MappingGeneration                       uint64
}

func migrationIdleUnknown(e error) error { return errors.Join(ErrUnknown, e) }
func migrationIdleUnsupported() error    { return errors.Join(ErrUnknown, ErrMigrationIdleUnsupported) }

func (g *Guard) ObserveMigrationIdle(ctx context.Context) (MigrationIdleReadback, error) {
	var out MigrationIdleReadback
	if g == nil || ctx == nil || ctx.Err() != nil {
		return out, migrationIdleUnknown(fmt.Errorf("original observation context missing"))
	}
	state, e := lockMigrationIdleExisting(ctx, g.config.StateDir)
	if e != nil {
		return out, migrationIdleUnknown(e)
	}
	defer state.close()
	id, e := g.kernel.Identity()
	if e != nil {
		return out, migrationIdleUnknown(e)
	}
	if id.VMUID != g.config.VMUID || id.ComputeInstanceID != g.config.ComputeInstanceID || g.config.SystemCgroup != (id.SystemCgroupInode != 0) {
		return out, migrationIdleUnknown(fmt.Errorf("original resource configuration differs"))
	}
	r, e := state.load()
	if e != nil || r == nil {
		return out, migrationIdleUnknown(errors.Join(e, fmt.Errorf("original resource journal missing")))
	}
	if e = r.validate(id); e != nil {
		return out, migrationIdleUnknown(e)
	}
	out, e = g.observeMigrationIdleLocked(ctx, state, r, (*Guard).migrationIdleArrayLocked)
	if e != nil {
		return MigrationIdleReadback{}, migrationIdleUnknown(e)
	}
	return out, nil
}

// arrayRead只有私有模型测试可替换，生产公开入口总是同原registry/pidfd实际读者。
func (g *Guard) observeMigrationIdleLocked(ctx context.Context, s *lockedState, r *record, arrayRead func(*Guard, *lockedState, *record) (migrationIdleArrayStamp, error)) (MigrationIdleReadback, error) {
	var out MigrationIdleReadback
	if r == nil || r.Bootstrap == nil || !r.Bootstrap.Applied || r.Birth == nil || r.Original != nil && !r.Applied || r.NormalSplitQuota == nil {
		return out, migrationIdleUnsupported()
	}
	if e := r.validate(r.Identity); e != nil {
		return out, migrationIdleUnknown(e)
	}
	// 原quota门同时核完整4/5阶段、每个原历史及同g原handoff fsync见证。不硬编码count。
	if e := g.checkNormalQuotaObservationLocked(s, r); e != nil {
		return out, e
	}
	if e := g.checkNormalQuotaResourceLocked(s, r); e != nil {
		return out, e
	}
	if e := g.rejectNormalSplitQuotaPendingLocked(s); e != nil {
		return out, e
	}
	if e := g.rejectArrayPendingLocked(s, r); e != nil {
		return out, e
	}
	before, e := normalQuotaReadStateWitness(s, r)
	if e != nil {
		return out, migrationIdleUnknown(e)
	}
	if e = g.kernel.VerifyProcess(*r.Birth); e != nil {
		return out, migrationIdleUnknown(e)
	}
	limits := r.Bootstrap.Original.Limits
	budget := r.Bootstrap.Original.BudgetCommitmentID
	revision := control.Uint64(0)
	if r.Held != nil {
		limits = r.Held.limits()
		budget = r.Held.BudgetCommitmentID
	}
	if r.Original != nil {
		revision = r.Original.Revision
	}
	if r.Cancelled != nil && r.Cancelled.Revision > revision {
		revision = r.Cancelled.Revision
	}
	limits.HugePools = append([]HugePool(nil), limits.HugePools...)
	actual, e := g.kernel.ReadBounds(r.Identity, limits)
	if e != nil {
		return out, migrationIdleUnknown(e)
	}
	if e = actual.matchesLimits(r.Identity, limits); e != nil {
		return out, migrationIdleUnknown(e)
	}
	if e = actual.systemPlacementMatches(limits.SystemMemoryMaxBytes); e != nil {
		return out, migrationIdleUnknown(e)
	}
	var stage *GuestPagePoolStageEvidence
	if r.Bootstrap.GuestPagePool != nil {
		v, e := g.guestPagePoolStageFreshLocked(ctx, s, r)
		if e != nil {
			return out, e
		}
		stage = &v
	}
	hugeSHA, e := g.migrationIdleHugeLocked(s, r, stage)
	if e != nil {
		return out, e
	}
	a, e := arrayRead(g, s, r)
	if e != nil {
		return out, e
	}
	original, _, quota, e := normalSplitQuotaRead(s, normalSplitQuotaCommandKey(r.NormalSplitQuota.Command))
	if e != nil {
		return out, e
	}
	quotaRaw, e := json.Marshal(quota)
	if e != nil {
		return out, e
	}
	if e = g.checkNormalQuotaResourceLocked(s, r); e != nil {
		return out, e
	}
	if e = g.rejectArrayPendingLocked(s, r); e != nil {
		return out, e
	}
	after, e := normalQuotaReadStateWitness(s, r)
	if e != nil || before != after {
		return out, migrationIdleUnknown(fmt.Errorf("original state changed during idle read"))
	}
	id, e := g.kernel.Identity()
	if e != nil || id != r.Identity {
		return out, migrationIdleUnknown(fmt.Errorf("original Guest changed during idle read"))
	}
	if e = g.kernel.VerifyProcess(*r.Birth); e != nil {
		return out, migrationIdleUnknown(e)
	}
	if e = ctx.Err(); e != nil {
		return out, e
	}
	protocol, e := migrationIdleQuotaProtocol(r.NormalSplitQuota, original, stage != nil)
	if e != nil {
		return out, migrationIdleUnknown(e)
	}
	out = MigrationIdleReadback{ProtocolVersion: 1, Scope: migrationIdleScope, Idle: true, Identity: r.Identity, IssuerFloorEpoch: r.Floor, BudgetCommitmentID: budget, ResourceRevision: revision, Birth: *r.Birth, NormalQuotaProtocolVersion: protocol, RootRecordSHA256: before.SHA256, QuotaJournalSHA256: physicalDigest(quotaRaw), ArrayRegistrySHA256: a.RegistrySHA, NativePolicySHA256: a.NativePolicySHA, ResourceSourceSHA256: a.ResourceSourceSHA, PGBootID: control.Uint64(a.PGBoot), ArrayMappingGeneration: control.Uint64(a.MappingGeneration), HugeCgroupJournalSHA256: hugeSHA, GuestPagePoolStage: stage, Limits: limits, Actual: actual}
	out.RootJournalSHA256, e = out.snapshotDigest()
	if e != nil {
		return MigrationIdleReadback{}, e
	}
	if e = out.Validate(); e != nil {
		return MigrationIdleReadback{}, migrationIdleUnknown(e)
	}
	return out, nil
}

// v4 是内部阶段格式，原控制器仍使用普通配额协议 1，在线收缩另有标记。
// 仅在整池来源、命令和原日志摘要一致时投影。快照保留实际日志摘要。
func migrationIdleQuotaProtocol(ref *normalSplitQuotaStateReference, v normalSplitQuotaOriginal, hasPool bool) (uint32, error) {
	expected, e := normalQuotaReference(v)
	if e != nil || ref == nil || !reflect.DeepEqual(expected, ref) {
		return 0, ErrUnknown
	}
	if ref.ProtocolVersion == 4 {
		if !hasPool || v.HugeTransition == nil || v.validate() != nil {
			return 0, ErrUnknown
		}
		return 1, nil
	}
	return ref.ProtocolVersion, nil
}

func (g *Guard) migrationIdleHugeLocked(s *lockedState, r *record, stage *GuestPagePoolStageEvidence) (string, error) {
	pending, hasPending, e := s.readPhysicalFile(hugeArrayCgroupPending)
	if e != nil {
		return "", e
	}
	complete, hasComplete, e := s.readPhysicalFile(hugeArrayCgroupComplete)
	if e != nil {
		return "", e
	}
	if stage == nil {
		if hasPending || hasComplete {
			return "", migrationIdleUnknown(fmt.Errorf("HugeTLB history has no complete original pool stage"))
		}
		for _, p := range r.Bootstrap.Original.Limits.HugePools {
			if p.Pages != 0 {
				return "", migrationIdleUnsupported()
			}
		}
		return "", nil
	}
	k, ok := g.kernel.(*linuxKernel)
	if !ok {
		return "", migrationIdleUnsupported()
	}
	raw, ok := hugeArrayCgroups.Load(k)
	if !ok {
		return "", migrationIdleUnknown(fmt.Errorf("original HugeTLB live binding missing"))
	}
	b := raw.(*hugeArrayCgroupBinding)
	if !b.ready.Load() || !hasPending || !hasComplete {
		return "", migrationIdleUnknown(fmt.Errorf("original HugeTLB durability/pending unconfirmed"))
	}
	expected := hugeArrayCgroupOriginal{ProtocolVersion: 1, Scope: "original-guest-hugetlb-array-cgroup-v1", Identity: r.Identity, Source: b.source, InitialLimits: r.Bootstrap.Original.Limits}
	want, e := json.Marshal(expected)
	if e != nil || string(want) != string(pending) || b.source.Policy.ResourceSourceSHA256 != stage.ResourceSourceSHA256 {
		return "", migrationIdleUnknown(fmt.Errorf("original HugeTLB source differs"))
	}
	var done hugeArrayCgroupDone
	if control.UnmarshalObject(complete, &done) != nil || done.ProtocolVersion != 1 || done.OriginalSHA256 != physicalDigest(pending) {
		return "", migrationIdleUnknown(fmt.Errorf("original HugeTLB complete prefix differs"))
	}
	record, _ := json.Marshal([2]string{physicalDigest(pending), physicalDigest(complete)})
	return physicalDigest(record), nil
}

// 原array-authority虽可早于真正populate存在，也必须逐条完整/同原journal耐久。
// 同时收集RPC完成见证用于同代摘要，绝不调用authorize/confirm/replay或补写complete。
func migrationIdleArrayHistoryLocked(s *lockedState, b *arrayGuardBinding, id Identity, floor control.Uint64) (string, error) {
	if b == nil || b.original == nil {
		return "", migrationIdleUnsupported()
	}
	fd, e := unix.Openat(int(s.dir.Fd()), ".", unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if e != nil {
		return "", e
	}
	scan := os.NewFile(uintptr(fd), "migration-idle-original-array-history")
	names, e := scan.Readdirnames(-1)
	closeErr := scan.Close()
	if e != nil || closeErr != nil {
		return "", migrationIdleUnknown(errors.Join(e, closeErr))
	}
	sort.Strings(names)
	witnesses := map[string]any{}
	for _, name := range names {
		authority := strings.HasPrefix(name, "array-authority.")
		rpc := strings.HasPrefix(name, "array-rpc.")
		if !authority && !rpc {
			continue
		}
		parts := strings.Split(name, ".")
		if len(parts) != 4 || !physicalDigestValid(parts[1]) || parts[3] != "json" || (parts[2] != "pending" && parts[2] != "complete") {
			return "", migrationIdleUnknown(fmt.Errorf("foreign original array history"))
		}
		key := parts[0] + "." + parts[1]
		if _, seen := witnesses[key]; seen {
			continue
		}
		if authority {
			intent, done, w, e := arrayAuthorityReadLocked(s, parts[1])
			if e != nil || done == nil || intent.Original.Birth != b.original.birthRef || intent.Original.Command.Identity != id || intent.Original.Command.IssuerEpoch > floor {
				return "", migrationIdleUnknown(fmt.Errorf("original array authority pending/source differs: %v", e))
			}
			if _, ok := b.journal.durable.Load(w); !ok {
				return "", migrationIdleUnknown(fmt.Errorf("original array authority lacks this Guard durability witness"))
			}
			witnesses[key] = w
		} else {
			intent, done, w, e := arrayRPCRead(s, parts[1])
			if e != nil || done == nil || intent.Birth != b.original.birthRef || intent.ResourceFloor > floor {
				return "", migrationIdleUnknown(fmt.Errorf("original array RPC pending/source differs: %v", e))
			}
			source := b.original.pending.Source
			if (intent.ProtocolVersion == 2) != !source.Policy.ArrayProvider.empty() ||
				intent.ProtocolVersion == 2 && (intent.HugeAdmission.Identity != id || intent.HugeAdmission.PolicySHA256 != source.PolicySHA256 ||
					intent.HugeAdmission.PostgresGID != source.Policy.ArrayProvider.HugetlbShmGroupGID) {
				return "", migrationIdleUnknown(fmt.Errorf("original HugeTLB RPC source does not bind the active Guest"))
			}
			if _, ok := b.rpc.durable.Load(w); !ok {
				return "", migrationIdleUnknown(fmt.Errorf("original array RPC lacks this Guard durability witness"))
			}
			witnesses[key] = w
		}
	}
	raw, e := json.Marshal(witnesses)
	if e != nil {
		return "", e
	}
	return physicalDigest(raw), nil
}
func (g *Guard) migrationIdleArrayLocked(s *lockedState, r *record) (migrationIdleArrayStamp, error) {
	var z migrationIdleArrayStamp
	raw, ok := arrayGuardBindings.Load(g)
	if !ok {
		return z, migrationIdleUnsupported()
	}
	b := raw.(*arrayGuardBinding)
	o := b.original
	if o == nil {
		return z, migrationIdleUnsupported()
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	if e := o.verifyOriginal(); e != nil {
		return z, migrationIdleUnknown(e)
	}
	if r.Birth == nil || *r.Birth != o.pending.Original || o.current == nil || o.current.retiring || o.failed {
		return z, migrationIdleUnknown(fmt.Errorf("original array generation inactive"))
	}
	for _, ready := range o.current.startup {
		if !ready {
			return z, migrationIdleUnknown(fmt.Errorf("original N0 population incomplete"))
		}
	}
	source, pg, e := readNativeBirthOriginalSource()
	if e != nil {
		return z, migrationIdleUnknown(e)
	}
	defer pg.Close()
	if source.binding != o.pending.Source || source.resource.Config != g.config {
		return z, migrationIdleUnknown(fmt.Errorf("original array readonly Source changed"))
	}
	if e = verifyNativeArrayHelperOriginal(source); e != nil {
		return z, e
	}
	observed, e := observeNativeBirthStageLocked(s, o.birthRef)
	if e != nil || observed.Phase != nativeBirthStageReleased || observed.Pending != o.pending {
		return z, migrationIdleUnknown(fmt.Errorf("original native release is unconfirmed: %v", e))
	}
	released, found, e := s.readPhysicalFile(nativeBirthStageName(o.birthRef.Nonce, "released"))
	if e != nil || !found || physicalDigest(released) != o.releasedSHA {
		return z, migrationIdleUnknown(fmt.Errorf("original native release bytes changed"))
	}
	history, e := migrationIdleArrayHistoryLocked(s, b, r.Identity, r.Floor)
	if e != nil {
		return z, e
	}
	packet, e := encodeArrayRegistryWire(o.current.request)
	if e != nil {
		return z, e
	}
	stamp := struct {
		Birth                                                  NativeBirthRef
		ReleasedSHA, RegistrationNonce, RequestSHA, HistorySHA string
		Files                                                  [4]arrayPopulateFile
	}{o.birthRef, o.releasedSHA, hex.EncodeToString(o.current.nonce[:]), physicalDigest(packet), history, o.current.identities}
	data, e := json.Marshal(stamp)
	if e != nil {
		return z, e
	}
	// 原four inode仍由同一registry pin持有；后续PG/LFC操作的pending不由本getter清除。
	for i, f := range o.current.files {
		if f == nil {
			return z, ErrUnknown
		}
		var st unix.Stat_t
		if e = unix.Fstat(int(f.Fd()), &st); e != nil {
			return z, e
		}
		if st.Dev != uint64(o.current.identities[i].Device) || st.Ino != uint64(o.current.identities[i].Inode) || st.Size != int64(o.current.identities[i].FileBytes) {
			return z, migrationIdleUnknown(fmt.Errorf("original array inode changed"))
		}
	}
	return migrationIdleArrayStamp{physicalDigest(data), source.binding.PolicySHA256, source.binding.Policy.ResourceSourceSHA256, o.current.request.PGBoot, o.current.request.MappingGeneration}, nil
}

// 与原资源锁相同顺序/校验，仅移除首次创建：缺原目录/锁就是Unknown，不能修补。
func lockMigrationIdleExisting(ctx context.Context, path string) (*lockedState, error) {
	if !filepath.IsAbs(path) || filepath.Clean(path) != path {
		return nil, fmt.Errorf("original state path differs")
	}
	fd, e := unix.Open(path, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return nil, e
	}
	dir := os.NewFile(uintptr(fd), path)
	if e = privateRegular(fd, unix.S_IFDIR); e != nil {
		dir.Close()
		return nil, e
	}
	lockfd, e := unix.Openat(fd, "lock", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		dir.Close()
		return nil, e
	}
	s := &lockedState{dir: dir, lock: os.NewFile(uintptr(lockfd), "original-resource-read-lock")}
	if e = privateRegular(lockfd, unix.S_IFREG); e != nil {
		s.close()
		return nil, e
	}
	return s.acquire(ctx, path)
}
