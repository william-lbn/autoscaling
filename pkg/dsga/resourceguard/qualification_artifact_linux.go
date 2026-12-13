//go:build linux && amd64

package resourceguard

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"golang.org/x/sys/unix"
	"reflect"
	"time"
)

// InspectGuestQualificationArtifact只消费ServeGuest已准备的原来源；不prepare、不fsync、
// 不写cap/WAL、不生成出生或资格。没有原producer或发生漂移只返回Unknown。
func (g *Guard) InspectGuestQualificationArtifact(ctx context.Context) (GuestQualificationArtifact, error) {
	return g.inspectQualification(ctx, g.normalSplitRuntimeInputs)
}

// Only the two consumers in this GET share a successful runtime read. Input
// failures are not cached: qualification keeps its independent retry. Live
// topology, original records and both freshLocked checks remain mandatory.
func (g *Guard) inspectStateQualification(ctx context.Context, huge bool) (uint32, GuestQualificationArtifact, error) {
	if g == nil || g.config.ExecutionModel != TrustedControllerExecutionModel {
		return 0, GuestQualificationArtifact{}, ErrUnknown
	}
	if ctx == nil || ctx.Err() != nil {
		return 0, GuestQualificationArtifact{}, ErrUnknown
	}
	l := qualificationReadLock{guard: g}
	defer l.close()
	read := func(call context.Context) (normalSplitInputs, error) {
		// 旧普通页第二次独立读取、前次输入失败或协议变更时，先释放原锁。
		l.close()
		return g.normalSplitInputsWithOrigin(call, l.observe)
	}
	return readStateQualification(ctx, huge, read, func(call context.Context, get splitInputReader) (GuestQualificationArtifact, error) {
		return g.inspectQualificationUsing(call, get, l.withRecord)
	})
}

// 此对象只属于单次同步 GET，不放进 Guard、全局表或派生上下文。
// 在 ISO 输入校验完毕后才取锁。物理来源和资格观察使用同一把锁，
// 不跨越最初独立的 InspectState，也不在锁内等待另一个 flock。
type qualificationReadLock struct {
	guard *Guard
	state *lockedState
}

func (l *qualificationReadLock) close() {
	if l.state != nil {
		l.state.close()
		l.state = nil
	}
}

func (l *qualificationReadLock) observe(ctx context.Context) (PhysicalKernelOrigin, error) {
	in, e := l.guard.physicalOriginRuntimeInputs()
	if e != nil {
		return PhysicalKernelOrigin{}, e
	}
	return l.observeInputs(ctx, in)
}

func (l *qualificationReadLock) observeInputs(ctx context.Context, in physicalOriginInputs) (PhysicalKernelOrigin, error) {
	if l.state != nil {
		return PhysicalKernelOrigin{}, ErrUnknown
	}
	state, e := lockState(ctx, l.guard.config.StateDir)
	if e != nil {
		return PhysicalKernelOrigin{}, e
	}
	l.state = state
	return l.guard.physicalOriginUsing(ctx, in, physicalOriginObserve, state)
}

func (l *qualificationReadLock) withRecord(ctx context.Context, fn func(*record, *lockedState) error) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	if l.state == nil {
		// Compact 等未经过物理来源读者的路径维持原锁协议。
		return l.guard.withRecord(ctx, fn)
	}
	// 连续持锁也要重新核对目录与锁本身。替换原路径、降级权限或改为
	// 软链接都必须失败关闭，不能在旧目录上为新一轮资格出具证明。
	if err := l.checkBinding(); err != nil {
		return err
	}
	id, err := l.guard.kernel.Identity()
	if err != nil {
		return err
	}
	return l.guard.withLockedRecord(l.state, id, fn)
}

func (l *qualificationReadLock) checkBinding() error {
	dir, e := openPrivateResourceStateDirectory(l.guard.config.StateDir)
	if e != nil {
		return e
	}
	defer dir.Close()
	fd, e := unix.Openat(int(dir.Fd()), "lock", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if e != nil {
		return e
	}
	defer unix.Close(fd)
	if e = privateRegular(fd, unix.S_IFREG); e != nil {
		return e
	}
	for _, pair := range [][2]int{{int(dir.Fd()), int(l.state.dir.Fd())}, {fd, int(l.state.lock.Fd())}} {
		var a, b unix.Stat_t
		if unix.Fstat(pair[0], &a) != nil || unix.Fstat(pair[1], &b) != nil || a.Dev != b.Dev || a.Ino != b.Ino {
			return ErrUnknown
		}
	}
	return nil
}

type splitInputReader func(context.Context) (normalSplitInputs, error)

func readStateQualification(ctx context.Context, huge bool, read splitInputReader, qualify func(context.Context, splitInputReader) (GuestQualificationArtifact, error)) (uint32, GuestQualificationArtifact, error) {
	if ctx == nil || ctx.Err() != nil {
		return 0, GuestQualificationArtifact{}, ErrUnknown
	}
	cost, _ := ctx.Value(rootReadCostKey{}).(*rootReadCost)
	begin := time.Now()
	in, err := read(ctx)
	if cost != nil {
		cost.runtimeInput += time.Since(begin)
	}
	var protocol uint32
	if err == nil {
		protocol = cacheProtocolForInputs(in)
	}
	// Keep independent qualification reads for ordinary guests without validated policy5.
	if err == nil && (huge || protocol == 3) {
		read = func(call context.Context) (normalSplitInputs, error) {
			if err := call.Err(); err != nil {
				return normalSplitInputs{}, err
			}
			return in, nil
		}
	}
	artifact, err := qualify(ctx, read)
	return protocol, artifact, err
}

func (g *Guard) inspectQualification(ctx context.Context, read splitInputReader) (GuestQualificationArtifact, error) {
	return g.inspectQualificationUsing(ctx, read, g.withRecord)
}

func (g *Guard) inspectQualificationUsing(ctx context.Context, read splitInputReader, withRecord func(context.Context, func(*record, *lockedState) error) error) (GuestQualificationArtifact, error) {
	var out GuestQualificationArtifact
	if g == nil || ctx == nil || ctx.Err() != nil || g.config.ExecutionModel != TrustedControllerExecutionModel {
		return out, ErrUnknown
	}
	value, ok := normalQuotaBudgetSources.Load(g)
	if !ok {
		return out, fmt.Errorf("%w: original normal budget source not prepared", ErrUnknown)
	}
	source, ok := value.(*normalQuotaBudgetSource)
	if !ok || source.guard != g {
		return out, ErrUnknown
	}
	inputs, e := read(ctx)
	if e != nil {
		return out, e
	}
	e = withRecord(ctx, func(r *record, s *lockedState) error {
		if r.Bootstrap == nil || !r.Bootstrap.Applied || r.Birth == nil {
			return ErrUnknown
		}
		cost, _ := ctx.Value(rootReadCostKey{}).(*rootReadCost)
		begin := time.Now()
		facts, terms, cpu, e := source.freshLocked(ctx, s, r)
		if cost != nil {
			cost.facts += time.Since(begin)
		}
		if e != nil {
			return e
		}
		begin = time.Now()
		topology, e := g.normalSplitLocked(ctx, inputs, normalSplitObserve, s)
		if cost != nil {
			cost.topology += time.Since(begin)
		}
		if e != nil {
			return e
		}
		before := topology.Current
		if before.Private == nil || before.Arrays == nil {
			return ErrUnknown
		}
		limitsNow := r.Bootstrap.Original.Limits
		if r.Held != nil {
			limitsNow = r.Held.limits()
		}
		begin = time.Now()
		actual, e := g.kernel.ReadBounds(r.Identity, limitsNow)
		if cost != nil {
			cost.bounds += time.Since(begin)
		}
		if e != nil {
			return e
		}
		view := r.view(actual)
		limits, e := view.ConfirmedLimits()
		if e != nil {
			return e
		}
		leaves, e := normalInflightSum(uint64(before.Private.MemoryMaxBytes), uint64(before.Arrays.MemoryMaxBytes))
		if e != nil {
			return e
		}
		plan, e := normalInflightPlanCPUFixed(facts, normalInflightPlanningInput{source.origin.MaximumBytes, leaves, uint64(limits.SystemMemoryMaxBytes)}, facts.Build, cpu)
		if e != nil {
			return e
		}
		outside, e := qualificationOutside(uint64(limits.SystemMemoryMaxBytes), plan, terms)
		if e != nil {
			return e
		}
		stateSHA, e := qualificationStateSHA(view)
		if e != nil {
			return e
		}
		boot, e := json.Marshal(view.Bootstrap)
		if e != nil {
			return e
		}
		factRaw, e := json.Marshal(facts)
		if e != nil {
			return e
		}
		termRaw, e := json.Marshal(terms)
		if e != nil {
			return e
		}
		origin := source.origin.Host.Prepared.Challenge
		out = GuestQualificationArtifact{ProtocolVersion: 1, Scope: GuestQualificationArtifactScope, VMShrinkPermit: false, Identity: r.Identity, Incarnation: origin.Identity.Incarnation, ConfigSecretUID: origin.ConfigSecretUID, ResourceSourceSHA256: origin.ResourceSHA256, RuntimeDocumentSHA256: origin.RuntimeSHA256, OriginalSourceSHA256: source.sourceSHA256, RootStateSHA256: stateSHA, RootBootstrapSHA256: physicalDigest(boot), MinimumVMBytes: origin.BusinessMinimum, MaximumVMBytes: origin.Maximum, BlockBytes: origin.Identity.BlockBytes, ObservedGuestMemTotalBytes: actual.GuestMemTotalBytes, MaximumVCPUs: uint32(cpu), PrivateMemoryMaxBytes: before.Private.MemoryMaxBytes, ArraysMemoryMaxBytes: before.Arrays.MemoryMaxBytes, CurrentLimits: limits, OriginalPhysical: source.origin.Physical, CurrentFacts: factRaw, InflightTerms: termRaw, MinimumNormalBytes: control.Uint64(plan.ConditionalNormalTargetBytes), Outside: outside}
		cache, e := g.cacheQualificationSourceLocked(ctx, s, r, inputs, topology, source.sourceSHA256)
		if e != nil {
			return e
		}
		if cache != nil {
			out.ProtocolVersion = 2
			out.Scope = GuestQualificationArtifactScopeV2
			out.CacheSource = cache
		}
		if facts.Build.HugeMigrationPoolOnly() {
			out.ProtocolVersion, out.Scope = 3, guestHugeQualificationScope
			begin = time.Now()
			out.GuestHugeRoot, e = g.guestHugeQualificationRootLocked(ctx, s, r, view)
			if cost != nil {
				cost.huge += time.Since(begin)
			}
			if e != nil {
				return e
			}
			out.GuestHugeRoot.OriginalHostReferenceSHA256, e = source.origin.Host.SHA256()
			if e != nil {
				return e
			}
		}
		if e = out.Validate(); e != nil {
			return e
		}
		// 输出前再次核原kernel/硬域/WAL；facts只含稳定硬界/拓扑/配置，不含RSS/free/current。
		// MOVABLE拓扑或CPU/terms并发漂移有意Unknown；不丢弃第二次CPU/分项返回值。
		begin = time.Now()
		again, againTerms, againCPU, e := source.freshLocked(ctx, s, r)
		if cost != nil {
			cost.facts += time.Since(begin)
		}
		if e != nil {
			return e
		}
		b, e := json.Marshal(again)
		if e != nil || string(b) != string(factRaw) || !reflect.DeepEqual(againTerms, terms) || againCPU != cpu {
			return errors.Join(ErrUnknown, fmt.Errorf("qualification source changed across read"))
		}
		if cache != nil {
			last, e := g.cacheQualificationSourceLocked(ctx, s, r, inputs, topology, source.sourceSHA256)
			if e != nil || last == nil || *cache != *last {
				return errors.Join(ErrUnknown, e, fmt.Errorf("cache source changed across original read"))
			}
		}
		return nil
	})
	if e != nil {
		return GuestQualificationArtifact{}, e
	}
	return out, nil
}
