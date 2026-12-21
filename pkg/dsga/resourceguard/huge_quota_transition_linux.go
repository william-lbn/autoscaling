//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// 此记录只由 Root 从原 Held（首次为 Bootstrap）和 NativeBirth 重建。
// 它不在外部信封中。完成后 Held 已更新，仍须用原日志中的两端核验重读。
type hugeQuotaTransition struct {
	Original     Limits `json:"original"`
	PolicySHA256 string `json:"policy_sha256"`
}

func (h *hugeQuotaTransition) validate(v normalSplitQuotaOriginal) error {
	if h == nil || v.CacheAllocation != nil || !physicalDigestValid(h.PolicySHA256) ||
		v.Original.Arrays == nil || v.TargetArraysBytes != v.Original.Arrays.MemoryMaxBytes ||
		h.Original.MemoryMaxBytes != v.Original.Parent.MemoryMaxBytes {
		return ErrUnknown
	}
	i, err := hugeQuotaPhysicalIndex(h.Original, v.Command.limits())
	if err != nil || h.Original.HugePools[i].Pages == 0 || v.Command.HugePools[i].Pages == 0 {
		return fmt.Errorf("original HugeTLB transition must keep positive 2 MiB capacity and fixed normal limits")
	}
	return nil
}

// 每步最多容许该步的回执丢失。尚无意图时禁止超前，第二步完成后禁止回退。
func hugeQuotaStepAllowed(count, step int) bool {
	switch count {
	case 0:
		return step == 0
	case 1:
		return step == 0 || step == 1
	case 2:
		return step == 1 || step == 2
	case 3, 4:
		return step == 2
	default:
		return false
	}
}

type hugeQuotaProgress struct {
	transition *hugeQuotaTransition
	observed   hugeQuotaObserved
	count      int
}

func hugeQuotaHeld(r *record) Limits {
	if r.Held != nil {
		return r.Held.limits()
	}
	return r.Bootstrap.Original.Limits
}

// 原 Resource 锁内核对外层交接、原事务和物理进度。旧协议不能借 pending 进入新分支。
func hugeQuotaCheckPrefix(r *record, c Command, h *hugeQuotaTransition, original normalSplitQuotaOriginal, count int) error {
	if r == nil || r.Bootstrap == nil || !r.Bootstrap.Applied || r.Bootstrap.GuestPagePool == nil ||
		r.Identity != c.Identity || h == nil || count < 0 || count > 4 {
		return ErrUnknown
	}
	held := hugeQuotaHeld(r)
	same := r.Original != nil && reflect.DeepEqual(*r.Original, c)
	if count == 0 && !same {
		if (r.Original != nil && !r.Applied) || !reflect.DeepEqual(h.Original, held) {
			return ErrUnknown
		}
		return nil
	}
	if !same || r.NormalSplitQuota == nil || r.NormalSplitQuota.ProtocolVersion != 4 || !reflect.DeepEqual(r.NormalSplitQuota.Command, c) {
		return ErrUnknown
	}
	if r.Applied {
		if count != 4 || r.Held == nil || !reflect.DeepEqual(*r.Held, c) {
			return ErrUnknown
		}
	} else if !reflect.DeepEqual(h.Original, held) {
		return ErrUnknown
	}
	if count > 0 {
		ref, e := normalQuotaReference(original)
		if e != nil || !reflect.DeepEqual(ref, r.NormalSplitQuota) || !reflect.DeepEqual(h, original.HugeTransition) || !reflect.DeepEqual(original.Command, c) {
			return ErrUnknown
		}
	}
	return nil
}

func (g *Guard) hugeQuotaStateLocked(s *lockedState, r *record, c Command, retained *hugeQuotaTransition) (*hugeQuotaProgress, error) {
	if r == nil || r.Bootstrap == nil {
		return nil, ErrUnknown
	}
	old := hugeQuotaHeld(r)
	if retained != nil {
		old = retained.Original
	} else if reflect.DeepEqual(old.HugePools, c.HugePools) {
		return nil, nil
	}
	k, ok := g.kernel.(*linuxKernel)
	if !ok || k == nil || r.Bootstrap.GuestPagePool == nil || r.Birth == nil || !r.Birth.matches(c) {
		return nil, ErrUnknown
	}
	src, e := k.guestPagePoolBootstrapOriginal(s, r.Bootstrap.Original)
	target := c.limits()
	if e != nil || src == nil || src.source.ProtocolVersion != 2 || !src.plan.build.HugeMigrationPoolOnly() ||
		guestPagePoolSourceMatches(src, r.Bootstrap.Original, r.Bootstrap.GuestPagePool) != nil ||
		guestPagePoolImmutableTarget(src.plan, src.source, old) != nil || guestPagePoolImmutableTarget(src.plan, src.source, target) != nil {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("unconfirmed original Runtime4 Guest pool source"))
	}
	old.HugePools = append([]HugePool(nil), old.HugePools...)
	h := &hugeQuotaTransition{Original: old, PolicySHA256: src.native.PolicySHA256}
	if retained != nil && !reflect.DeepEqual(h, retained) {
		return nil, ErrUnknown
	}
	original, count, _, e := normalSplitQuotaRead(s, normalSplitQuotaCommandKey(c))
	if e != nil || hugeQuotaCheckPrefix(r, c, h, original, count) != nil {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("Guest pool journal and original resource differ"))
	}
	if e = k.hugeQuotaBind(s, r, old, target, count); e != nil {
		return nil, errors.Join(ErrUnknown, e)
	}
	observed, e := k.hugeQuotaRead(r.Identity, old, target)
	if e != nil || !hugeQuotaStepAllowed(count, observed.Step) || observed.Actual.HugeArrayPools == nil ||
		observed.Actual.HugeArrayPools.PolicySHA256 != h.PolicySHA256 || src.current.validateExact(r.Identity, observed.Actual.HugePools) != nil {
		return nil, errors.Join(ErrUnknown, e, fmt.Errorf("Guest pool readback outside original journal step"))
	}
	return &hugeQuotaProgress{h, observed, count}, nil
}

func (g *Guard) hugePendingPoolsLocked(s *lockedState, r *record) ([]HugePool, error) {
	if r == nil || r.Applied || r.Original == nil || r.NormalSplitQuota == nil || r.NormalSplitQuota.ProtocolVersion != 4 ||
		!reflect.DeepEqual(*r.Original, r.NormalSplitQuota.Command) {
		return nil, nil
	}
	v, n, _, err := normalSplitQuotaRead(s, normalSplitQuotaCommandKey(*r.Original))
	if err != nil || n == 0 {
		return nil, err
	}
	if v.HugeTransition == nil {
		return nil, ErrUnknown
	}
	x, err := g.hugeQuotaStateLocked(s, r, *r.Original, v.HugeTransition)
	if err != nil || x == nil || x.count != n {
		return nil, errors.Join(ErrUnknown, err)
	}
	return append([]HugePool(nil), x.observed.Actual.HugePools...), nil
}

func (g *Guard) quotaStepBudgetLocked(ctx context.Context, s *lockedState, r *record, v NormalQuotaEnvelope, before NormalSplitTopologySnapshot, private, arrays control.Uint64, progress *hugeQuotaProgress) (normalQuotaBudget, error) {
	if progress == nil {
		return g.normalQuotaBudgetPrivateLocked(ctx, s, r, before, private, arrays)
	}
	return g.hugeTransitionBudgetLocked(ctx, s, r, before, private, arrays, v, progress)
}

// 只有同一已落盘的原步骤可派发。失答时先读事实，已完成的步骤零写。
func (g *Guard) moveHugeQuotaLocked(ctx context.Context, s *lockedState, r *record, v normalSplitQuotaOriginal, step int) error {
	if ctx == nil || ctx.Err() != nil || step < 0 || step > 1 || r == nil || r.Applied || v.HugeTransition == nil {
		return ErrUnknown
	}
	o, count, _, err := normalSplitQuotaRead(s, normalSplitQuotaKey(v))
	if err != nil || count != step+1 || !reflect.DeepEqual(o, v) {
		return errors.Join(ErrUnknown, err)
	}
	x, err := g.hugeQuotaStateLocked(s, r, v.Command, v.HugeTransition)
	if err != nil || x == nil || x.count != count {
		return errors.Join(ErrUnknown, err)
	}
	if x.observed.Step == step+1 {
		return nil
	}
	k, ok := g.kernel.(*linuxKernel)
	if !ok || x.observed.Step != step {
		return ErrUnknown
	}
	if err = k.hugeQuotaMove(ctx, r.Identity, v.HugeTransition.Original, v.Command.limits(), step); err != nil {
		return errors.Join(ErrUnknown, err)
	}
	x, err = g.hugeQuotaStateLocked(s, r, v.Command, v.HugeTransition)
	if err != nil || ctx.Err() != nil || x == nil || x.count != count || x.observed.Step != step+1 {
		return errors.Join(ErrUnknown, err)
	}
	return nil
}
