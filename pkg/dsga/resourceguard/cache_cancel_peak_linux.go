//go:build linux

package resourceguard

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"reflect"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// 此函数只核原 Root 已创建的 peak envelope 和完整 quota 前缀，不从 RPC
// 声明制造预算。原 actor/handoff 仍独立要求同 Guard 的耐久见证；恢复时
// 本函数允许读完整原文件，避免在显式 metadata recover 前另造死锁。
func normalCacheCancelPeakLocked(s *lockedState, v NormalQuotaEnvelope, before NormalSplitTopologySnapshot) (normalSplitQuotaOriginal, error) {
	var zero normalSplitQuotaOriginal
	fail := func(err error) (normalSplitQuotaOriginal, error) {
		return zero, errors.Join(ErrUnknown, err)
	}
	if s == nil || v.Phase != CacheCancelBeforePGRetainParentPhase || v.Validate() != nil || v.CacheQuota.CancelPeak == nil {
		return fail(fmt.Errorf("before-PG cancellation lacks original peak selector"))
	}
	peak := *v.CacheQuota.CancelPeak
	raw, exists, err := s.readPhysicalFile(normalQuotaEnvelopeName(peak))
	if err != nil || !exists || len(raw) > MaxNormalQuotaEnvelopeBytes+1024 {
		return fail(errors.Join(fmt.Errorf("before-PG cancellation original peak envelope absent"), err))
	}
	var entry normalQuotaStoredEnvelope
	if err = control.UnmarshalObjectBounded(raw, &entry, MaxNormalQuotaEnvelopeBytes+1024, 16384); err != nil {
		return fail(err)
	}
	canonical, err := json.Marshal(entry)
	p := entry.Envelope
	if err != nil || !bytes.Equal(canonical, raw) || entry.ProtocolVersion != 1 || control.ValidateID(entry.FromBudgetCommitmentID, "original budget") != nil ||
		p.Phase != "cache-reserve-peak" || p.ProtocolVersion != 3 || p.CacheQuota == nil || !reflect.DeepEqual(p.Command, peak) ||
		p.PGRequest != v.PGRequest || !reflect.DeepEqual(p.PGFence, v.PGFence) || !reflect.DeepEqual(p.CacheQuota.Provider, v.CacheQuota.Provider) ||
		p.CacheQuota.LFCRequest.AllocationPlanSHA256 != v.CacheQuota.LFCRequest.AllocationPlanSHA256 {
		return fail(fmt.Errorf("before-PG cancellation changed original Root/PG/Plan source"))
	}
	l, baseline := v.CacheQuota.LFCRequest, p.CacheQuota.LFCObserved.Observed
	if l.FromLimitBytes != baseline.SharedLimitBytes || l.ExpectedLFCGeneration != baseline.LFCGeneration || l.ExpectedLFCSequence != baseline.LFCSequence {
		return fail(fmt.Errorf("before-PG cancellation stopped another LFC generation"))
	}
	original, count, _, err := normalSplitQuotaRead(s, normalSplitQuotaCommandKey(peak))
	request, requestErr := json.Marshal(v.PGRequest)
	if err != nil || requestErr != nil || count != normalSplitQuotaCompleteCount(original) || original.CacheAllocation == nil ||
		original.CacheAllocation.Phase != "reserve-peak" || !reflect.DeepEqual(original.Command, peak) ||
		original.PGRequestSHA256 != physicalDigest(request) || original.CacheAllocation.AllocationPlanSHA256 != l.AllocationPlanSHA256 ||
		normalSplitCacheQuotaMatches(original, before, 3) != nil {
		return fail(errors.Join(fmt.Errorf("before-PG cancellation lacks the complete original actual peak prefix"), err, requestErr))
	}
	return original, nil
}

// 复用原全族 authority/RPC 耐久见证，不把旧 rejectArrayPending 的较窄
// populate/RPC 检查冒充全部空闲。调用者持 resource flock；此处只加原
// registry.mu，不能再调用会重锁它的 rejectArrayPendingLocked。
func (g *Guard) normalCacheCancelArrayHistoryLocked(s *lockedState, r *record) error {
	if g == nil || s == nil || r == nil || r.Birth == nil {
		return ErrUnknown
	}
	value, ok := arrayGuardBindings.Load(g)
	if !ok {
		return ErrUnknown
	}
	b, ok := value.(*arrayGuardBinding)
	if !ok || b == nil || b.original == nil {
		return ErrUnknown
	}
	o := b.original
	o.mu.Lock()
	defer o.mu.Unlock()
	if o.verifyOriginal() != nil || o.current == nil || o.current.retiring || len(o.retained) != 0 || *r.Birth != o.pending.Original {
		return ErrUnknown
	}
	_, err := migrationIdleArrayHistoryLocked(s, b, r.Identity, r.Floor)
	return err
}
