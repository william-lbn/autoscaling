//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"reflect"
)

// Step 只表示实读能证明的完整步骤数。派发权仍来自同一资源锁下的原意图。
type hugeQuotaObserved struct {
	Actual Evidence
	Step   int
}

type hugeQuotaPhysical struct {
	id          Identity
	old, target Limits
	index       int
	policy      string
	gid         uint32
	sample      func() (Evidence, error)
	io          hugeArrayBoundIO
}

// 只准原整池向量的 2 MiB 一项变化，零页的其他 hstate 也必须保留。
func hugeQuotaPhysicalIndex(old, target Limits) (int, error) {
	if old.Validate() != nil || target.Validate() != nil || len(old.HugePools) != len(target.HugePools) {
		return -1, ErrUnknown
	}
	index := -1
	for i, p := range old.HugePools {
		next := target.HugePools[i]
		if p == next {
			continue
		}
		if p.PageSizeKB != 2048 || next.PageSizeKB != 2048 || p.Pages == 0 || next.Pages == 0 || index != -1 {
			return -1, ErrUnknown
		}
		index = i
	}
	old.HugePools, target.HugePools = nil, nil
	if index < 0 || !reflect.DeepEqual(old, target) {
		return -1, ErrUnknown
	}
	return index, nil
}

// 重启后只在原资源锁内，核实原启动来源、实际阶段与已认证 WAL 进度后恢复读者。
// 未发布的临时绑定不进入全局缓存，也不调用启动阶段的设置或恢复写者。
func (k *linuxKernel) hugeQuotaBind(s *lockedState, r *record, old, target Limits, count int) error {
	if k == nil || s == nil || r == nil || r.Bootstrap == nil || !r.Bootstrap.Applied ||
		r.Bootstrap.Original.Identity != r.Identity || r.Bootstrap.GuestPagePool == nil || count < 0 || count > 4 {
		return ErrUnknown
	}
	stage := r.Bootstrap.GuestPagePool
	c := r.Bootstrap.Original
	src, err := k.guestPagePoolBootstrapOriginal(s, c)
	if err != nil || src == nil || src.source.ProtocolVersion != 2 || guestPagePoolSourceMatches(src, c, stage) != nil ||
		stage.validate(c, true) != nil || stage.FinalObserved.HugeArrayPools.PolicySHA256 != src.native.PolicySHA256 ||
		stage.FinalObserved.HugeArrayPools.PostgresGID != src.native.Policy.ArrayProvider.HugetlbShmGroupGID {
		return errors.Join(ErrUnknown, err)
	}
	var fresh *hugeArrayCgroupBinding
	if raw, found := hugeArrayCgroups.Load(k); found {
		b, ok := raw.(*hugeArrayCgroupBinding)
		if !ok || b == nil || !b.ready.Load() || b.source != src.native {
			return ErrUnknown
		}
	} else {
		fresh = &hugeArrayCgroupBinding{source: src.native}
	}
	q, err := k.hugeQuotaPhysical(r.Identity, old, target, fresh)
	if err != nil {
		return err
	}
	if err = q.confirmBinding(src.current, count); err != nil {
		return err
	}
	if fresh != nil {
		fresh.ready.Store(true)
		if _, loaded := hugeArrayCgroups.LoadOrStore(k, fresh); loaded {
			return ErrUnknown
		}
	}
	return nil
}

func (q hugeQuotaPhysical) confirmBinding(current guestPagePoolObservation, count int) error {
	seen, err := q.observe(false)
	if err != nil || !hugeQuotaStepAllowed(count, seen.Step) || current.validateExact(q.id, seen.Actual.HugePools) != nil {
		return errors.Join(ErrUnknown, err)
	}
	return nil
}

func (k *linuxKernel) hugeQuotaPhysical(id Identity, old, target Limits, fresh *hugeArrayCgroupBinding) (hugeQuotaPhysical, error) {
	var q hugeQuotaPhysical
	i, err := hugeQuotaPhysicalIndex(old, target)
	if err != nil || k == nil || id.Validate() != nil || k.config.ExecutionModel != TrustedControllerExecutionModel {
		return q, ErrUnknown
	}
	raw, found := hugeArrayCgroups.Load(k)
	b, _ := raw.(*hugeArrayCgroupBinding)
	if fresh != nil {
		if found {
			return q, ErrUnknown
		}
		b = fresh
	} else if b == nil || !b.ready.Load() {
		return q, ErrUnknown
	}
	p := b.source.Policy
	source, plan, err := k.guestPagePoolOriginalPlan()
	if err != nil || source.ProtocolVersion != 2 || !plan.build.HugeMigrationPoolOnly() ||
		plan.sourceSHA != p.ResourceSourceSHA256 || plan.runtimeSHA != p.RuntimeDocumentSHA256 ||
		guestPagePoolPolicyReference(plan.guestPagePool, p.GuestPagePoolProtocolVersion, p.GuestPagePoolPolicySHA256) != nil ||
		guestPagePoolImmutableTarget(plan, source, old) != nil || guestPagePoolImmutableTarget(plan, source, target) != nil ||
		p.ArrayProvider.Validate() != nil || p.ArrayProvider.PageBytes[0] != 2<<20 {
		return q, errors.Join(ErrUnknown, err)
	}
	old.HugePools = append([]HugePool(nil), old.HugePools...)
	target.HugePools = append([]HugePool(nil), target.HugePools...)
	q = hugeQuotaPhysical{id: id, old: old, target: target, index: i, policy: b.source.PolicySHA256,
		gid: p.ArrayProvider.HugetlbShmGroupGID, io: hugeArrayBoundIO{read: readNumber, write: writeNumber}}
	q.sample = func() (Evidence, error) {
		// 复核真实内核、计费挂载、全池与迁移 ABI，拒绝把两次不同的现场拼成一步。
		e, err := k.ReadBounds(id, old)
		if err == nil && fresh != nil && e.HugeArrayPools == nil {
			e.HugeArrayPools, err = hugeArrayReadObserved(b.source, id, old)
		}
		if err != nil || e.HugeArrayPools == nil {
			return e, errors.Join(ErrUnknown, err)
		}
		facts, err := k.guestPagePoolFacts()
		if err != nil || facts.validateExact(id, e.HugePools) != nil || len(facts.Pools) != len(e.HugeArrayPools.Pools) {
			return e, errors.Join(ErrUnknown, err)
		}
		for j, f := range facts.Pools {
			h := e.HugeArrayPools.Pools[j]
			if f.FreePages != h.FreePages || f.ReservedPages != h.ReservedPages {
				return e, ErrUnknown
			}
		}
		again, err := hugeArrayReadObserved(b.source, id, old)
		if err != nil || !reflect.DeepEqual(again, e.HugeArrayPools) {
			return e, errors.Join(ErrUnknown, err)
		}
		current, err := k.Identity()
		bound, loaded := hugeArrayCgroups.Load(k)
		if err != nil || current != id || fresh != nil && loaded || fresh == nil && (bound != b || !b.ready.Load()) {
			return e, errors.Join(ErrUnknown, err)
		}
		return e, nil
	}
	return q, nil
}

func (k *linuxKernel) hugeQuotaRead(id Identity, old, target Limits) (hugeQuotaObserved, error) {
	q, err := k.hugeQuotaPhysical(id, old, target, nil)
	if err != nil {
		return hugeQuotaObserved{}, err
	}
	return q.observe(false)
}

func (k *linuxKernel) hugeQuotaMove(ctx context.Context, id Identity, old, target Limits, step int) error {
	q, err := k.hugeQuotaPhysical(id, old, target, nil)
	if err != nil {
		return err
	}
	return q.move(ctx, step)
}

// 池与双限在唯一的合法中间态不同，先按实读整池核普通域，再逐项核双限。
// half 只供本次调用第一次写 max 之后的同步确认，重入绝不承认半写状态。
func (q hugeQuotaPhysical) observe(half bool) (hugeQuotaObserved, error) {
	e, err := q.sample()
	out := hugeQuotaObserved{Actual: e}
	a := e.HugeArrayPools
	if err != nil || a == nil || a.validateObserved(q.id) != nil || a.PolicySHA256 != q.policy || a.PostgresGID != q.gid || len(a.Pools) != len(q.old.HugePools) {
		return out, errors.Join(ErrUnknown, err)
	}
	before, after := q.old.HugePools[q.index].Pages, q.target.HugePools[q.index].Pages
	h := a.Pools[q.index]
	physical := q.old
	if h.PoolPages == after {
		physical = q.target
	}
	main := e
	main.HugeArrayPools = nil
	if !main.CgroupPopulated || main.matchesLimits(q.id, physical) != nil || main.systemPlacementMatches(physical.SystemMemoryMaxBytes) != nil {
		return out, ErrUnknown
	}
	for i, v := range a.Pools {
		p := q.target.HugePools[i]
		cap := p.PageSizeKB * 1024 * p.Pages
		floor, err := hugetlbSysfsUsedReservedPages(uint64(v.PoolPages), uint64(v.SurplusPages), uint64(v.FreePages), uint64(v.ReservedPages))
		if err != nil || v.validateMigrationPool() != nil || v.Migration.Inflight != 0 ||
			v.PageSizeKB != p.PageSizeKB || v.PoolPages != physical.HugePools[i].Pages ||
			floor > uint64(p.Pages) || hugeArrayCountersFit(uint64(cap), uint64(v.CurrentBytes), uint64(v.ReservedCurrentBytes)) != nil ||
			i != q.index && (v.MaxBytes != cap || v.ReservedMaxBytes != cap) {
			return out, ErrUnknown
		}
	}
	from, to := before<<21, after<<21
	large, smallCap := before, to
	if before < after {
		large, smallCap = after, from
	}
	if half {
		if h.PoolPages != large || h.MaxBytes != to || h.ReservedMaxBytes != from {
			return out, ErrUnknown
		}
		return out, nil
	}
	if h.MaxBytes != h.ReservedMaxBytes {
		return out, ErrUnknown
	}
	switch {
	case h.PoolPages == before && h.MaxBytes == from:
		out.Step = 0
	case h.PoolPages == large && h.MaxBytes == smallCap:
		out.Step = 1
	case h.PoolPages == after && h.MaxBytes == to:
		out.Step = 2
	default:
		return out, ErrUnknown
	}
	return out, nil
}

// 一次仅执行一整步。失败不回滚、不补写、不在旧态自行重试。
func (q hugeQuotaPhysical) move(ctx context.Context, step int) error {
	if ctx == nil || ctx.Err() != nil || step < 0 || step > 1 {
		return ErrUnknown
	}
	state, err := q.observe(false)
	if err != nil {
		return err
	}
	if state.Step == step+1 {
		return nil
	}
	if state.Step != step {
		return ErrUnknown
	}
	before, after := uint64(q.old.HugePools[q.index].Pages), uint64(q.target.HugePools[q.index].Pages)
	write := func(path string, limit bool, from, to uint64) error {
		n, err := q.io.read(path, limit)
		if err != nil || n != from || ctx.Err() != nil {
			return errors.Join(ErrUnknown, err, ctx.Err())
		}
		if err = q.io.write(path, to); err != nil {
			return errors.Join(ErrUnknown, err)
		}
		return nil
	}
	if (before < after) == (step == 0) {
		if err = write(poolDirectory(2048)+"/nr_hugepages", false, before, after); err != nil {
			return err
		}
	} else {
		const prefix = pgCgroup + "/hugetlb.2MB"
		if err = write(prefix+".max", true, before<<21, after<<21); err != nil {
			return err
		}
		if _, err = q.observe(true); err != nil {
			return err
		}
		if err = write(prefix+".rsvd.max", true, before<<21, after<<21); err != nil {
			return err
		}
	}
	state, err = q.observe(false)
	if err != nil || state.Step != step+1 || ctx.Err() != nil {
		return errors.Join(ErrUnknown, err, ctx.Err())
	}
	return nil
}
