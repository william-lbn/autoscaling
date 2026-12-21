//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"math"
	"reflect"
)

func (g *Guard) ApplyNormalQuota(ctx context.Context, v NormalQuotaEnvelope) (NormalQuotaEvidence, error) {
	return g.normalQuota(ctx, v, "apply")
}
func (g *Guard) ObserveNormalQuota(ctx context.Context, v NormalQuotaEnvelope) (NormalQuotaEvidence, error) {
	return g.normalQuota(ctx, v, "observe")
}
func (g *Guard) ReplayNormalQuota(ctx context.Context, v NormalQuotaEnvelope) (NormalQuotaEvidence, error) {
	return g.normalQuota(ctx, v, "replay")
}
func (g *Guard) RecoverNormalQuota(ctx context.Context, v NormalQuotaEnvelope) (NormalQuotaEvidence, error) {
	return g.normalQuota(ctx, v, "recover")
}

type normalQuotaStoredEnvelope struct {
	// 内部版本 2 只用于切换整池。保存首次拓扑，避免外层意图落盘后、
	// 首个 WAL 前失答时用波动的 memory.current 重算出另一份意图。
	HugeOriginal           *normalSplitQuotaOriginal `json:"huge_original,omitempty"`
	ProtocolVersion        uint32                    `json:"protocol_version"`
	Envelope               NormalQuotaEnvelope       `json:"envelope"`
	FromBudgetCommitmentID string                    `json:"from_budget_commitment_id"`
}

func (e normalQuotaStoredEnvelope) checkOriginal(c Command) error {
	if e.HugeOriginal == nil {
		if e.ProtocolVersion == 1 {
			return nil
		}
		return ErrUnknown
	}
	v := e.HugeOriginal
	if e.ProtocolVersion != 2 || v.HugeTransition == nil || v.validate() != nil || !reflect.DeepEqual(v.Command, c) {
		return ErrUnknown
	}
	return nil
}

func normalQuotaEnvelopeName(c Command) string {
	return "normal-quota-envelope." + normalSplitQuotaCommandKey(c) + ".json"
}

// 外层只传已落账原事实；真正cap授权只在同resource flock内生产。锁外读取原只读
// topology输入，避免ObservePhysicalKernelOrigin重取resource锁；锁内仍fresh核原内核。
func (g *Guard) normalQuota(ctx context.Context, v NormalQuotaEnvelope, mode string) (NormalQuotaEvidence, error) {
	var out NormalQuotaEvidence
	if g == nil || ctx == nil || g.config.ExecutionModel != TrustedControllerExecutionModel || v.Validate() != nil {
		return out, normalQuotaFailure(1044, ErrUnknown)
	}
	v = cloneNormalQuota(v)
	inputs, e := g.normalSplitRuntimeInputs(ctx)
	if e != nil {
		return out, normalQuotaFailure(1049, errors.Join(ErrUnknown, e))
	}
	e = g.withRecord(ctx, func(r *record, s *lockedState) error {
		raw, err := json.Marshal(v)
		if err != nil || len(raw) > MaxNormalQuotaEnvelopeBytes {
			return normalQuotaFailure(1054, ErrUnknown)
		}
		stored, exists, err := s.readPhysicalFile(normalQuotaEnvelopeName(v.Command))
		if err != nil {
			return normalQuotaFailure(1058, errors.Join(ErrUnknown, err))
		}
		if r.Bootstrap == nil {
			return normalQuotaFailure(1061, ErrUnknown)
		}
		fromBudget := r.Bootstrap.Original.BudgetCommitmentID
		if r.Held != nil {
			fromBudget = r.Held.BudgetCommitmentID
		}
		entry := normalQuotaStoredEnvelope{ProtocolVersion: 1, Envelope: v, FromBudgetCommitmentID: fromBudget}
		if exists {
			if control.UnmarshalObject(stored, &entry) != nil || entry.checkOriginal(v.Command) != nil || control.ValidateID(entry.FromBudgetCommitmentID, "original budget") != nil {
				return normalQuotaFailure(1070, ErrUnknown)
			}
			retained, err := json.Marshal(entry.Envelope)
			if err != nil || !bytes.Equal(raw, retained) {
				return normalQuotaFailure(1074, errors.Join(ErrUnknown, fmt.Errorf("normal quota original envelope changed")))
			}
			fromBudget = entry.FromBudgetCommitmentID
		}
		if !exists && mode != "apply" && mode != "replay" {
			return normalQuotaFailure(1079, errors.Join(ErrUnknown, fmt.Errorf("normal quota original envelope absent")))
		}
		top, err := g.normalSplitLocked(ctx, inputs, normalSplitObserve, s)
		if err != nil {
			return normalQuotaFailure(1083, err)
		}
		original, count, _, err := normalSplitQuotaRead(s, normalSplitQuotaCommandKey(v.Command))
		if err != nil {
			return normalQuotaFailure(1087, err)
		}
		if exists && mode == "apply" && (count != normalSplitQuotaCompleteCount(original) || !r.Applied || r.Original == nil || !reflect.DeepEqual(*r.Original, v.Command)) {
			return normalQuotaFailure(1090, errors.Join(ErrUnknown, fmt.Errorf("normal quota retained envelope requires explicit replay")))
		}
		effective := mode
		if mode == "replay" {
			// 仅显式恢复由Root原锁内事实选择首次交付或同原意图重放。
			// 普通Observe不据缺记录或HTTP Unknown推导任何写动作。
			effective, err = normalQuotaReplayModeVersionLocked(r, v.Command, exists, count, v.ProtocolVersion)
			if err != nil {
				return normalQuotaFailure(1092, err)
			}
		}
		if count == 0 {
			original.Original = top.Current
			if entry.HugeOriginal != nil {
				original = *entry.HugeOriginal
			}
		}
		auth, err := g.normalQuotaAuthorizeLocked(ctx, s, r, v, top, original.Original, fromBudget, original.HugeTransition)
		if err != nil {
			return normalQuotaFailure(1097, err)
		}
		if exists && ((entry.HugeOriginal != nil) != (auth.original.HugeTransition != nil) ||
			entry.HugeOriginal != nil && !reflect.DeepEqual(*entry.HugeOriginal, auth.original)) {
			return normalQuotaFailure(1100, ErrUnknown)
		}
		if count > 0 && !reflect.DeepEqual(auth.original, original) {
			return normalQuotaFailure(1100, errors.Join(ErrUnknown, fmt.Errorf("normal quota retained authorization changed")))
		}
		if !exists {
			if auth.original.HugeTransition != nil {
				entry.ProtocolVersion, entry.HugeOriginal = 2, &auth.original
			}
			encodedEntry, encodeErr := json.Marshal(entry)
			if encodeErr != nil || len(encodedEntry) > 64<<10 {
				return normalQuotaFailure(1105, errors.Join(ErrUnknown, encodeErr))
			}
			if err = s.createPhysicalFile(normalQuotaEnvelopeName(v.Command), encodedEntry); err != nil {
				return normalQuotaFailure(1108, errors.Join(ErrUnknown, err))
			}
		} else if mode == "replay" || mode == "recover" {
			// 明确恢复只同步同一原信封；普通Observe严格零写。
			if err = s.syncPhysicalFile(normalQuotaEnvelopeName(v.Command)); err != nil {
				return normalQuotaFailure(1113, errors.Join(ErrUnknown, err))
			}
		}
		actual, err := g.normalQuotaHandoffLocked(ctx, s, r, auth, effective, normalQuotaHandoffDiskIO())
		if err != nil {
			return normalQuotaFailure(1122, err)
		}
		out = NormalQuotaEvidence{ProtocolVersion: 1, EnvelopeSHA256: physicalDigest(raw), Command: cloneCommand(v.Command), Actual: actual}
		if v.ProtocolVersion == 3 {
			kernel, ok := g.kernel.(normalSplitQuotaKernel)
			if !ok {
				return ErrUnknown
			}
			split, e := kernel.normalSplitRead()
			if e != nil || normalSplitQuotaMatches(auth.original, split, true, true) != nil {
				return errors.Join(ErrUnknown, e)
			}
			a := auth.original
			c := a.CacheAllocation
			out.ProtocolVersion = 3
			out.CacheQuota = &NormalCacheQuotaEvidence{ProtocolVersion: 3, PrivateBaseFloorBytes: c.PrivateBaseFloorBytes,
				PrivateMemoryMaxBytes: split.Private.MemoryMaxBytes, ArraysMemoryMaxBytes: split.Arrays.MemoryMaxBytes,
				ForceUpperBytes: a.ForceUpperBytes, CounterGapBytes: a.CounterGapBytes,
				PrivateCgroupDevice: split.Private.Device, PrivateCgroupInode: split.Private.Inode,
				ArraysCgroupDevice: split.Arrays.Device, ArraysCgroupInode: split.Arrays.Inode, MappingGeneration: a.MappingGeneration,
				SourceSHA256: a.SourceSHA256, SplitIntentSHA256: a.SplitIntentSHA256, SplitCompletionSHA256: a.SplitCompletionSHA256}
		}
		return normalQuotaFailure(1125, out.validateFor(v))
	})
	if e != nil {
		return NormalQuotaEvidence{}, normalQuotaFailure(1128, errors.Join(ErrUnknown, e))
	}
	return out, nil
}

func (g *Guard) normalQuotaAuthorizeLocked(ctx context.Context, s *lockedState, r *record, v NormalQuotaEnvelope, top NormalSplitTopologyResult, before NormalSplitTopologySnapshot, fromBudget string, retained *hugeQuotaTransition) (normalSplitQuotaAuthorization, error) {
	fail := func(stage uint16, e error) (normalSplitQuotaAuthorization, error) {
		return normalSplitQuotaAuthorization{}, normalQuotaFailure(stage, errors.Join(ErrUnknown, e))
	}
	c := v.Command
	if ctx.Err() != nil || r.Birth == nil || r.Bootstrap == nil || !r.Bootstrap.Applied || !r.Birth.matches(c) || r.Identity != c.Identity ||
		c.IssuerEpoch > r.Floor || c.PidsMaxTasks != r.taskLimit() || c.SystemMemoryMaxBytes != r.systemLimit() || c.AddressSpaceMaxBytes != r.addressSpaceLimit() {
		return fail(2140, fmt.Errorf("normal quota original identity or fixed bounds differ"))
	}
	if e := g.kernel.VerifyProcess(*r.Birth); e != nil {
		return fail(2143, e)
	}
	if e := g.rejectArrayPendingLocked(s, r); e != nil {
		return fail(2146, e)
	}
	var cancelPeak *normalSplitQuotaOriginal
	if v.Phase == CacheCancelBeforePGRetainParentPhase {
		peak, err := normalCacheCancelPeakLocked(s, v, before)
		if err != nil {
			return fail(2147, err)
		}
		if err := g.normalCacheCancelArrayHistoryLocked(s, r); err != nil {
			return fail(2148, err)
		}
		cancelPeak = &peak
	}
	progress, e := g.hugeQuotaStateLocked(s, r, c, retained)
	if e != nil {
		return fail(2150, e)
	}
	arrays, generation, e := g.normalQuotaArraysLocked(ctx, s, r, v, before, progress)
	if e != nil {
		return fail(2150, e)
	}
	if cancelPeak != nil && cancelPeak.MappingGeneration != generation {
		return fail(2151, fmt.Errorf("before-PG cancellation changed the original array mapping generation"))
	}
	targetPrivate, cacheOriginal, e := normalCacheQuotaPrivateTarget(v, top.Original.Policy, before)
	if e != nil {
		return fail(2152, e)
	}
	budget, e := g.quotaStepBudgetLocked(ctx, s, r, v, before, targetPrivate, arrays, progress)
	if e != nil {
		return fail(2154, e)
	}
	if cancelPeak != nil && (cancelPeak.SourceSHA256 != budget.sourceSHA256 || cancelPeak.SplitIntentSHA256 != top.IntentSHA256 ||
		cancelPeak.SplitCompletionSHA256 != top.CompletionSHA256 || cancelPeak.CacheAllocation.PrivateBaseFloorBytes != top.Original.Policy.PrivateBaseFloorBytes) {
		return fail(2155, fmt.Errorf("before-PG cancellation changed the original physical Source/floor"))
	}
	// 真实来源的全部物理/外域上界必须落入原目标；不能用一次current或conditional
	// planning填空，也不能缩小保留的Outside预算。
	if !physicalDigestValid(budget.sourceSHA256) || budget.physicalUpperBytes == 0 || budget.physicalUpperBytes > v.PGRequest.TargetVMMemoryBytes || budget.outsideUpperBytes > c.OutsideUpperBytes {
		return fail(2159, fmt.Errorf("normal quota physical/outside budget unavailable"))
	}
	req, _ := json.Marshal(v.PGRequest)
	original := normalSplitQuotaOriginal{Command: c, SourceSHA256: budget.sourceSHA256, SplitIntentSHA256: top.IntentSHA256, SplitCompletionSHA256: top.CompletionSHA256, PGRequestSHA256: physicalDigest(req), MappingGeneration: generation, Original: before, TargetArraysBytes: arrays, ForceUpperBytes: budget.forceUpperBytes, CounterGapBytes: budget.counterGapBytes}
	original.CacheAllocation = cacheOriginal
	if progress != nil {
		original.HugeTransition = progress.transition
	}
	if e := original.validate(); e != nil {
		return fail(2164, e)
	}
	handoff := &normalQuotaBudgetHandoff{fromBudgetCommitmentID: fromBudget, toBudgetCommitmentID: c.BudgetCommitmentID, requestSHA256: original.PGRequestSHA256}
	if !normalQuotaBudgetHeldMatches(r, c, handoff) {
		return fail(2168, fmt.Errorf("normal quota old/new budget handoff changed"))
	}
	auth := normalSplitQuotaAuthorization{original: original, budgetHandoff: handoff}
	// callback固定在本生产工厂创建，绝非HTTP/测试可替换授权检查；每步重新消费同原
	// PG对象/实际helper/内核预算，不能保存一次成功观察跨交易使用。
	auth.check = func(checkCtx context.Context, state *lockedState, record *record, want normalSplitQuotaOriginal) error {
		if checkCtx == nil || checkCtx.Err() != nil || !reflect.DeepEqual(want, original) || record.Birth == nil || !record.Birth.matches(c) || !normalQuotaBudgetHeldMatches(record, c, handoff) {
			return normalQuotaFailure(2575, ErrUnknown)
		}
		if e := g.kernel.VerifyProcess(*record.Birth); e != nil {
			return normalQuotaFailure(2578, e)
		}
		if e := g.rejectArrayPendingLocked(state, record); e != nil {
			return normalQuotaFailure(2581, e)
		}
		if cancelPeak != nil {
			again, err := normalCacheCancelPeakLocked(state, v, before)
			if err != nil || !reflect.DeepEqual(again, *cancelPeak) {
				return normalQuotaFailure(2582, errors.Join(ErrUnknown, err))
			}
			if err := g.normalCacheCancelArrayHistoryLocked(state, record); err != nil {
				return normalQuotaFailure(2583, err)
			}
		}
		fresh, e := g.hugeQuotaStateLocked(state, record, c, original.HugeTransition)
		if e != nil || (fresh != nil) != (progress != nil) {
			return normalQuotaFailure(2584, errors.Join(ErrUnknown, e))
		}
		a, gen, e := g.normalQuotaArraysLocked(checkCtx, state, record, v, before, fresh)
		if e != nil || a != arrays || gen != generation {
			return normalQuotaFailure(2585, errors.Join(ErrUnknown, e))
		}
		next, e := g.quotaStepBudgetLocked(checkCtx, state, record, v, before, targetPrivate, arrays, fresh)
		if e != nil || next != budget {
			return normalQuotaFailure(2589, errors.Join(ErrUnknown, e, fmt.Errorf("normal quota budget source changed")))
		}
		return nil
	}
	if progress != nil {
		auth.hugeMove = func(stepCtx context.Context, step int) error {
			return g.moveHugeQuotaLocked(stepCtx, s, r, original, step)
		}
	}
	return auth, nil
}

// 原resource flock→registry.mu；helper RPC同一resource锁串行。持续A硬cap与固定
// reserve覆盖未来合法helper；原helper未唯一退出/旧代未知时不允许本交易。
func (g *Guard) normalQuotaArraysLocked(ctx context.Context, state *lockedState, r *record, v NormalQuotaEnvelope, before NormalSplitTopologySnapshot, progress *hugeQuotaProgress) (control.Uint64, control.Uint64, error) {
	if before.Arrays == nil {
		return 0, 0, normalQuotaFailure(3200, ErrUnknown)
	}
	value, ok := arrayGuardBindings.Load(g)
	if !ok {
		return 0, 0, normalQuotaFailure(3201, ErrUnknown)
	}
	b, ok := value.(*arrayGuardBinding)
	if !ok || b == nil || b.original == nil {
		return 0, 0, normalQuotaFailure(3205, ErrUnknown)
	}
	o := b.original
	o.mu.Lock()
	defer o.mu.Unlock()
	if ctx.Err() != nil || normalQuotaFailure(3410, o.verifyOriginal()) != nil || o.current == nil || o.current.retiring || len(o.retained) != 0 || r.Birth == nil || *r.Birth != o.pending.Original || o.current.request.PGBoot != uint64(v.PGRequest.Key.Instance.PGBootID) {
		return 0, 0, normalQuotaFailure(3211, ErrUnknown)
	}
	if err := g.normalQuotaPGControlsLocked(ctx, state, o); err != nil {
		return 0, 0, normalQuotaFailure(3214, err)
	}
	current := o.current
	for _, done := range current.startup {
		if !done {
			return 0, 0, normalQuotaFailure(3219, ErrUnknown)
		}
	}
	files, ids, e := arrayRegistryOpenMappings(o.procfd, o.pidfd, current.request)
	if e != nil {
		return 0, 0, normalQuotaFailure(3224, e)
	}
	for _, f := range files {
		defer f.Close()
	}
	if ids != current.identities {
		return 0, 0, normalQuotaFailure(3230, ErrUnknown)
	}
	policy := o.pending.Source.Policy
	if validateNativeArrayHelperPolicy(policy, true) != nil {
		return 0, 0, normalQuotaFailure(3240, ErrUnknown)
	}
	if !policy.ArrayProvider.empty() {
		if e := g.checkHugeQuotaArraysLocked(r, o.pending.Source, v, current.request, before.Arrays.MemoryMaxBytes, progress); e != nil {
			return 0, 0, normalQuotaFailure(3240, e)
		}
		return before.Arrays.MemoryMaxBytes, control.Uint64(current.request.MappingGeneration), nil
	}
	if progress != nil {
		return 0, 0, ErrUnknown
	}
	if v.ProtocolVersion == 3 {
		// 原类型已由NativeBirth完整解码/审核；只读挑出明确新profile，不能旧1隐式升级。
		raw, e := json.Marshal(policy)
		if e != nil {
			return 0, 0, ErrUnknown
		}
		var profile struct {
			ProtocolVersion uint32 `json:"protocol_version"`
			Cache           uint32 `json:"cache_allocation_protocol_version"`
		}
		if json.Unmarshal(raw, &profile) != nil || profile.ProtocolVersion != 2 || profile.Cache != 3 {
			return 0, 0, errors.Join(ErrUnknown, fmt.Errorf("PAN requires original NativeBirth cache-v3 profile"))
		}
		target, e := normalCacheQuotaArrayTarget(v, current.request, policy.ArrayHelperReserveBytes, before.Arrays.MemoryMaxBytes)
		return target, control.Uint64(current.request.MappingGeneration), e
	}
	target, err := normalQuotaArrayTarget(v, current.request, policy.ArrayHelperReserveBytes, before.Arrays.MemoryMaxBytes)
	return target, control.Uint64(current.request.MappingGeneration), err
}

// 只在原锁内校验过同一 PG pin、数组映射和 policy 后计算；没有独立授权入口。
func normalQuotaArrayTarget(v NormalQuotaEnvelope, request arrayRegistryWireRequest, reserve control.Uint64, originalArrays control.Uint64) (control.Uint64, error) {
	if originalArrays == 0 || (v.Phase != "pre-grow" && !v.releasedShrink()) {
		return 0, normalQuotaFailure(3241, ErrUnknown)
	}
	snapshot := v.PGFence.Observed
	if v.PGResponse != nil {
		snapshot = v.PGResponse.Observed
	} else if v.PGShared != nil {
		snapshot = v.PGShared.Observed
	}
	total := uint64(reserve)
	for i, a := range snapshot.Arrays {
		span := request.Ranges[i]
		n := uint64(v.PGRequest.TargetBuffers)
		if n > math.MaxUint64/span.Element {
			return 0, normalQuotaFailure(3247, ErrUnknown)
		}
		upper := (n*span.Element + span.Page - 1) &^ (span.Page - 1)
		if v.releasedShrink() {
			actualUpper, err := normalQuotaReleasedArrayUpper(a, span, n)
			if err != nil {
				return 0, normalQuotaFailure(3253, err)
			}
			upper = actualUpper
		}
		if v.Phase == "pre-grow" && uint64(a.CommittedUpperBytes) > upper {
			upper = uint64(a.CommittedUpperBytes)
		}
		if upper > span.Mapped || total > math.MaxUint64-upper {
			return 0, normalQuotaFailure(3261, ErrUnknown)
		}
		total += upper
	}
	if total > math.MaxInt64-(64<<10-1) {
		return 0, normalQuotaFailure(3266, ErrUnknown)
	}
	target := (total + (64 << 10) - 1) &^ uint64((64<<10)-1)
	// 扩容前只保留或增加同原数组域的硬限；bootstrap 的保守 cap 不等于实际数组占用。
	// released-shrink 仍使用完整四数组释放证明计算出的更低目标，不走此保留分支。
	if v.Phase == "pre-grow" && target < uint64(originalArrays) {
		target = uint64(originalArrays)
	}
	return control.Uint64(target), nil
}
