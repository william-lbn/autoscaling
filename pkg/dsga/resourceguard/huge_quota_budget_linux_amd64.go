//go:build linux && amd64

package resourceguard

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// 普通来源仍要求整池逐项等于 Held，未有 Held 则等于原启动目标。
// 只有原切换日志选定了具体阶段，才可在未交接 Held 时核对该阶段的实测池。
func (f normalInflightSourceFacts) matchBudgetPoolStage(r *record, stage []HugePool) error {
	if !f.Build.HugeMigrationPoolOnly() {
		if stage != nil {
			return ErrUnknown
		}
		return nil
	}
	if r == nil || r.Bootstrap == nil || !r.Bootstrap.Applied {
		return ErrUnknown
	}
	limits := hugeQuotaHeld(r)
	if stage != nil {
		if !reflect.DeepEqual(stage, limits.HugePools) && (r.Applied || r.Original == nil || r.NormalSplitQuota == nil ||
			r.NormalSplitQuota.ProtocolVersion != 4 || !reflect.DeepEqual(*r.Original, r.NormalSplitQuota.Command) || !reflect.DeepEqual(stage, r.Original.HugePools)) {
			return ErrUnknown
		}
		limits.HugePools = stage
	}
	return f.matchOriginalGuestHugeLimits(limits)
}

// 初始化仅恢复预算来源，不确认写入或交接。未找到专用阶段时走原有严格校验。
func (o *normalQuotaBudgetSource) checkInitialBudgetLocked(ctx context.Context, s *lockedState, r *record, in initialPrebootGuestInputs) error {
	if in.source.ProtocolVersion == 2 && in.requirements.build.HugeMigrationPoolOnly() && r.Original != nil && !r.Applied {
		pools, err := o.guard.hugePendingPoolsLocked(s, r)
		if err != nil {
			return errors.Join(ErrUnknown, err)
		}
		if pools != nil {
			old := hugeQuotaHeld(r)
			if err = hugeBudgetEndpoints(in, r, old, r.Original.limits(), pools); err != nil {
				return errors.Join(ErrUnknown, err)
			}
			_, _, _, err = o.freshForPoolStageLocked(ctx, s, r, pools)
			return err
		}
	}
	_, _, _, err := o.freshLocked(ctx, s, r)
	return err
}

// 原只读 Runtime4 及其同源策略约束两端。仅允许 2 MiB 池变化，其他维度全部冻结。
func hugeBudgetEndpoints(in initialPrebootGuestInputs, r *record, old, target Limits, actual []HugePool) error {
	plan, source := in.requirements, in.source
	if r == nil || r.Bootstrap == nil || !r.Bootstrap.Applied || r.Bootstrap.GuestPagePool == nil ||
		source.ProtocolVersion != 2 || source.Config.ExecutionModel != TrustedControllerExecutionModel ||
		!plan.build.HugeMigrationPoolOnly() || plan.guestPagePool != r.Bootstrap.GuestPagePool.Policy ||
		sameBootstrapSource(source, r.Bootstrap.Original) != nil || old.OutsideUpperBytes != source.Limits.OutsideUpperBytes ||
		guestPagePoolImmutableTarget(plan, source, old) != nil || guestPagePoolImmutableTarget(plan, source, target) != nil {
		return fmt.Errorf("original Guest pool transition source or bounds differ")
	}
	prior := hugeQuotaHeld(r)
	if r.Original != nil && !r.Applied {
		if r.NormalSplitQuota == nil || r.NormalSplitQuota.ProtocolVersion != 4 || !reflect.DeepEqual(r.NormalSplitQuota.Command, *r.Original) ||
			!reflect.DeepEqual(r.Original.limits(), target) || !reflect.DeepEqual(prior, old) {
			return ErrUnknown
		}
	} else {
		replay := r.Applied && r.Held != nil && r.NormalSplitQuota != nil && r.NormalSplitQuota.ProtocolVersion == 4 &&
			reflect.DeepEqual(r.NormalSplitQuota.Command, *r.Held) && reflect.DeepEqual(prior, target)
		if (!reflect.DeepEqual(prior, old) && !replay) || !reflect.DeepEqual(actual, prior.HugePools) {
			return ErrUnknown
		}
	}
	i, err := hugeQuotaPhysicalIndex(old, target)
	if err != nil || old.HugePools[i].Pages == 0 || target.HugePools[i].Pages == 0 ||
		(!reflect.DeepEqual(actual, old.HugePools) && !reflect.DeepEqual(actual, target.HugePools)) {
		return fmt.Errorf("unexpected Guest pool transition dimensions")
	}
	return nil
}

// 每次回调重新采集原始事实，不能把目标页数填入内核事实来计算目标预算。
func (g *Guard) hugeTransitionBudgetLocked(ctx context.Context, s *lockedState, r *record, before NormalSplitTopologySnapshot, targetPrivate, targetArrays control.Uint64, v NormalQuotaEnvelope, progress *hugeQuotaProgress) (normalQuotaBudget, error) {
	if progress == nil || progress.transition == nil {
		return normalQuotaBudget{}, ErrUnknown
	}
	old, target := progress.transition.Original, v.Command.limits()
	actual, targetVM := progress.observed.Actual.HugePools, v.PGRequest.TargetVMMemoryBytes
	fail := func(err error) (normalQuotaBudget, error) { return normalQuotaBudget{}, errors.Join(ErrUnknown, err) }
	if g == nil || ctx == nil || ctx.Err() != nil || s == nil || r == nil || r.validate(r.Identity) != nil || before.Identity != r.Identity ||
		g.config.ExecutionModel != TrustedControllerExecutionModel || before.Private == nil || before.Arrays == nil ||
		targetPrivate == 0 || targetArrays == 0 || before.Private.MemoryMaxBytes != targetPrivate || before.Arrays.MemoryMaxBytes != targetArrays ||
		before.Parent.MemoryMaxBytes != old.MemoryMaxBytes || splitBasic(before) != nil {
		return fail(nil)
	}
	value, _ := normalQuotaBudgetSources.Load(g)
	source, ok := value.(*normalQuotaBudgetSource)
	k, linux := g.kernel.(*linuxKernel)
	if !ok || source == nil || source.guard != g || !physicalDigestValid(source.sourceSHA256) || !linux || k == nil {
		return fail(nil)
	}
	in, err := g.initialPrebootInputs(source.origin.Host.Prepared.Challenge)
	if err != nil {
		return fail(err)
	}
	if err = hugeBudgetEndpoints(in, r, old, target, actual); err != nil {
		return fail(err)
	}
	if targetVM < in.challenge.BusinessMinimum || targetVM > in.challenge.Maximum || in.challenge.Identity.BlockBytes == 0 || targetVM%in.challenge.Identity.BlockBytes != 0 {
		return fail(fmt.Errorf("Guest pool target VM geometry differs"))
	}
	facts, terms, cpu, err := source.freshForPoolStageLocked(ctx, s, r, actual)
	if err != nil {
		return fail(err)
	}
	// 再核同一组父子硬限及实际可用内存。过渡中两个大页 cgroup 上限由原阶段分别核对。
	now, err := k.normalSplitRead()
	if err != nil || normalSplitQuotaMatches(normalSplitQuotaOriginal{Original: before}, now, false, false) != nil {
		return fail(errors.Join(err, fmt.Errorf("Guest pool transition normal topology changed")))
	}
	read, err := k.ReadBounds(r.Identity, old)
	if err != nil || read.Identity != r.Identity || read.MemoryMaxBytes != old.MemoryMaxBytes || read.HugeArrayPools == nil ||
		!reflect.DeepEqual(read.HugePools, actual) || !read.HugeOvercommitDisabled || read.HugeSurplusPages != 0 ||
		read.systemPlacementMatches(old.SystemMemoryMaxBytes) != nil || ctx.Err() != nil || len(read.HugeArrayPools.Pools) != len(actual) {
		return fail(errors.Join(err, fmt.Errorf("Guest pool transition physical readback differs")))
	}
	for i, h := range read.HugeArrayPools.Pools {
		if h.validateMigrationPool() != nil || h.Migration.Inflight != 0 || h.PoolPages != actual[i].Pages || h.PageSizeKB != actual[i].PageSizeKB {
			return fail(fmt.Errorf("Guest pool transition migration source changed"))
		}
	}
	leaves, err := normalInflightSum(uint64(targetPrivate), uint64(targetArrays))
	if err != nil {
		return fail(err)
	}
	input := normalInflightPlanningInput{MaximumBytes: source.origin.MaximumBytes, NormalLeavesBytes: leaves, SystemBytes: uint64(old.SystemMemoryMaxBytes)}
	start, err := progress.budgetStart(r, v, read)
	if err != nil {
		return fail(err)
	}
	budget, err := hugeBudgetProjection(facts, terms, cpu, input, start, target, read.GuestMemTotalBytes, targetVM)
	if err != nil {
		return fail(err)
	}
	budget.sourceSHA256 = source.sourceSHA256
	return budget, nil
}

// VM 缩容后，Finalize 还要用同一原命令复证。只有四条日志完整、Held 已交接、
// 两次物理读数均为终态时才按目标复证。最后一次写已生效但交接未完成仍保留原峰值。
func (p *hugeQuotaProgress) budgetStart(r *record, v NormalQuotaEnvelope, fresh Evidence) (Limits, error) {
	if p == nil || p.transition == nil || r == nil {
		return Limits{}, ErrUnknown
	}
	old := p.transition.Original
	if !r.Applied || p.count == 0 || !v.releasedShrink() {
		return old, nil
	}
	c := v.Command
	target := c.limits()
	if v.PGRequest.Kind != control.Shrink || v.PGResponse == nil || p.count != 4 || p.observed.Step != 2 ||
		r.Identity != c.Identity || r.Original == nil || r.Held == nil || r.NormalSplitQuota == nil ||
		r.NormalSplitQuota.ProtocolVersion != 4 || !reflect.DeepEqual(*r.Original, c) ||
		!reflect.DeepEqual(*r.Held, c) || !reflect.DeepEqual(r.NormalSplitQuota.Command, c) {
		return Limits{}, ErrUnknown
	}
	for _, e := range []Evidence{p.observed.Actual, fresh} {
		if !e.CgroupPopulated || e.HugeArrayPools == nil || e.HugeArrayPools.PolicySHA256 != p.transition.PolicySHA256 ||
			e.matches(c) != nil {
			return Limits{}, ErrUnknown
		}
	}
	return target, nil
}

// 固定 N、P、A 和 Outside，且仅一个 hstate 变化，故两端较大者就是全程峰值。
// 实测计划已含整池一次。仅替换整池分项，确保两阶段返回同一个目标预算。
func hugeBudgetProjection(facts normalInflightSourceFacts, terms normalInflightSourceTerms, cpu uint64, input normalInflightPlanningInput, old, target Limits, guest, targetVM control.Uint64) (normalQuotaBudget, error) {
	var zero normalQuotaBudget
	if !facts.Build.HugeMigrationPoolOnly() || cpu != uint64(facts.Physical.PossibleCPUs) {
		return zero, ErrUnknown
	}
	plan, err := normalInflightPlanCPUFixed(facts, input, facts.Build, cpu)
	if err != nil {
		return zero, err
	}
	outside, err := qualificationOutside(input.SystemBytes, plan, terms)
	if err != nil || outside.TotalBytes > target.OutsideUpperBytes || plan.ConditionalNormalTargetBytes > uint64(target.MemoryMaxBytes) {
		return zero, fmt.Errorf("Guest pool transition exceeds normal or outside bounds")
	}
	previous, err := old.TotalUpperBytes()
	if err != nil {
		return zero, err
	}
	next, err := target.TotalUpperBytes()
	if err != nil || !plan.CandidateFits || uint64(guest) > input.MaximumBytes || max(previous, next) > uint64(guest) ||
		uint64(targetVM) > input.MaximumBytes || next > uint64(targetVM) {
		return zero, fmt.Errorf("Guest pool transition exceeds usable or target memory")
	}
	// 仍用原先的带溢出检查的整池求和，核对实测分解再投影目标。
	measured := target
	measured.MemoryMaxBytes = control.Uint64(plan.ConditionalNormalTargetBytes)
	measured.OutsideUpperBytes = outside.TotalBytes
	projected, err := measured.TotalUpperBytes()
	if err != nil || projected > next {
		return zero, ErrUnknown
	}
	pools, _, err := facts.guestHugePhysicalPools()
	if err != nil || (!reflect.DeepEqual(pools, old.HugePools) && !reflect.DeepEqual(pools, target.HugePools)) {
		return zero, errors.Join(ErrUnknown, err)
	}
	measured.HugePools = pools
	current, err := measured.TotalUpperBytes()
	if err != nil || current != plan.TotalRequiredBytes || current > max(previous, next) {
		return zero, fmt.Errorf("Guest pool transition source budget differs")
	}
	return normalQuotaBudget{
		forceUpperBytes:    control.Uint64(plan.ConditionalForceChargeBytes),
		counterGapBytes:    control.Uint64(terms.CounterHierarchyGapBytes),
		outsideUpperBytes:  outside.TotalBytes,
		physicalUpperBytes: control.Uint64(projected),
	}, nil
}
