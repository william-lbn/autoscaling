//go:build linux

package resourceguard

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// recoverCacheCancelTargetsLocked 只承接旧 Owner 已实际完成的 P0 限额，
// 补齐其原 WAL 丢失的 metadata 尾部。调用者持原 resource flock，已走生产
// auth factory；这里没有 cap writer，也不借接管把旧 body 改成新 epoch。
// 未到目标、原意图不存在或其它族仍 Unknown，不能从数值相近推断 NoEffect。
func (g *Guard) recoverCacheCancelTargetsLocked(ctx context.Context, s *lockedState, r *record, auth normalSplitQuotaAuthorization, disk normalSplitQuotaIO) error {
	fail := func(err error) error { return errors.Join(ErrUnknown, err) }
	v := auth.original
	ref, err := normalQuotaReference(v)
	if g == nil || ctx == nil || s == nil || r == nil || ctx.Err() != nil || auth.check == nil ||
		v.validate() != nil || v.CacheAllocation == nil || v.CacheAllocation.Phase != "cancel-before-pg-retain-parent" ||
		err != nil || r.validate(v.Command.Identity) != nil || r.Applied || r.Floor <= v.Command.IssuerEpoch ||
		r.Birth == nil || !r.Birth.matches(v.Command) || r.Original == nil || !reflect.DeepEqual(*r.Original, v.Command) ||
		r.NormalSplitQuota == nil || !reflect.DeepEqual(r.NormalSplitQuota, ref) || r.Held == nil ||
		disk.create == nil || disk.syncFile == nil || disk.syncDir == nil {
		return fail(fmt.Errorf("observed cancellation recovery lacks original pending intent or higher fence"))
	}
	peak := cloneCommand(*r.Held)
	peak.Revision++
	if !reflect.DeepEqual(peak, v.Command) {
		return fail(fmt.Errorf("observed cancellation recovery changed original retained parent"))
	}
	for _, pool := range v.Command.HugePools {
		if pool.Pages != 0 {
			return fail(fmt.Errorf("observed cancellation recovery cannot project Guest Huge source"))
		}
	}
	// 只读内核接口使本路径结构上不能回退到旧 epoch 的 cap replay。
	k, ok := g.kernel.(interface {
		normalSplitRead() (NormalSplitTopologySnapshot, error)
	})
	if !ok {
		return fail(fmt.Errorf("observed cancellation recovery lacks exact split reader"))
	}
	key := normalSplitQuotaKey(v)
	old, count, witness, err := normalSplitQuotaRead(s, key)
	stages := normalSplitQuotaStageList(v)
	if err != nil || count < 1 || count >= len(stages) || !reflect.DeepEqual(old, v) {
		return fail(errors.Join(err, fmt.Errorf("observed cancellation recovery requires existing original partial prefix")))
	}
	// 同一原信封已经由生产 Root 接收，不能拿 RPC 中另一份意图补签日志。
	raw, exists, err := s.readPhysicalFile(normalQuotaEnvelopeName(v.Command))
	var entry normalQuotaStoredEnvelope
	if err != nil || !exists || control.UnmarshalObjectBounded(raw, &entry, MaxNormalQuotaEnvelopeBytes+1024, 16384) != nil ||
		entry.ProtocolVersion != 1 || entry.Envelope.Validate() != nil || entry.Envelope.Phase != CacheCancelBeforePGRetainParentPhase ||
		!reflect.DeepEqual(entry.Envelope.Command, v.Command) || entry.FromBudgetCommitmentID != r.Held.BudgetCommitmentID ||
		entry.Envelope.CacheQuota.Provider.Cost == nil || entry.Envelope.CacheQuota.Provider.Cost.MainIsHugetlb ||
		entry.Envelope.CacheQuota.Provider.Cost.HugetlbMainAndArraysUpperBytes != 0 {
		return fail(errors.Join(err, fmt.Errorf("observed cancellation recovery lost original normal envelope")))
	}
	canonical, err := json.Marshal(entry)
	if err != nil || !bytes.Equal(canonical, raw) {
		return fail(fmt.Errorf("observed cancellation envelope is not original canonical bytes"))
	}
	request, err := json.Marshal(entry.Envelope.PGRequest)
	if err != nil || physicalDigest(request) != v.PGRequestSHA256 ||
		entry.Envelope.CacheQuota.LFCRequest.AllocationPlanSHA256 != v.CacheAllocation.AllocationPlanSHA256 {
		return fail(fmt.Errorf("observed cancellation recovery changed original PG/plan"))
	}
	if _, err = normalCacheCancelPeakLocked(s, entry.Envelope, v.Original); err != nil {
		return fail(err)
	}

	check := func() error {
		if err := ctx.Err(); err != nil {
			return err
		}
		if err := g.kernel.VerifyProcess(*r.Birth); err != nil {
			return err
		}
		if err := auth.check(ctx, s, r, v); err != nil {
			return err
		}
		if err := g.rejectArrayPendingLocked(s, r); err != nil {
			return err
		}
		now, err := k.normalSplitRead()
		if err != nil {
			return err
		}
		if err = normalSplitCacheQuotaMatches(v, now, 3); err != nil {
			return err
		}
		// cap 值与当前收费分别读取；实际仍超界只保留整峰值，不启动回收写。
		if now.Private.MemoryCurrentBytes > v.CacheAllocation.TargetPrivateBytes ||
			now.Arrays.MemoryCurrentBytes > v.TargetArraysBytes || now.Parent.MemoryCurrentBytes > v.Command.MemoryMaxBytes {
			return fmt.Errorf("observed cancellation charged memory still exceeds target")
		}
		return nil
	}
	if err = check(); err != nil {
		return fail(err)
	}
	// 所有历史仍须同 Source、同叶 inode、连续原几何且完整；只同步原 metadata，
	// 不把另一个 quota/array 的 Unknown 清成当前取消的成功。
	if err = g.recoverNormalQuotaAncestorsLocked(ctx, s, v, disk); err != nil {
		return fail(err)
	}
	syncPrefix := func(expectedCount int, before normalSplitQuotaWitness) error {
		for i := 0; i < expectedCount; i++ {
			if err := disk.syncFile(s, normalSplitQuotaName(key, stages[i])); err != nil {
				return err
			}
		}
		if err := disk.syncDir(s); err != nil {
			return err
		}
		_, n, after, err := normalSplitQuotaRead(s, key)
		if err != nil || n != expectedCount || after != before {
			return errors.Join(err, fmt.Errorf("observed cancellation original prefix changed during fsync"))
		}
		return nil
	}
	g.normalSplitQuotaJournal().durable.Delete(witness)
	if err = syncPrefix(count, witness); err != nil {
		return fail(err)
	}
	for count < len(stages) {
		if err = check(); err != nil {
			return fail(err)
		}
		old, n, before, err := normalSplitQuotaRead(s, key)
		if err != nil || n != count || !reflect.DeepEqual(old, v) {
			return fail(errors.Join(err, fmt.Errorf("observed cancellation original intent changed")))
		}
		entry := normalSplitQuotaEntry{3, normalSplitQuotaEntryScope(v), stages[count], v, before.SHA[count-1]}
		raw, err := json.Marshal(entry)
		if err != nil {
			return fail(err)
		}
		if err = disk.create(s, normalSplitQuotaName(key, stages[count]), raw); err != nil {
			return fail(err)
		}
		_, n, after, err := normalSplitQuotaRead(s, key)
		if err != nil || n != count+1 {
			return fail(errors.Join(err, fmt.Errorf("observed cancellation tail was not the original next stage")))
		}
		count, witness = n, after
		if err = syncPrefix(count, witness); err != nil {
			return fail(err)
		}
	}
	if err = check(); err != nil {
		return fail(err)
	}
	g.normalSplitQuotaJournal().durable.Store(witness, struct{}{})
	return nil
}
