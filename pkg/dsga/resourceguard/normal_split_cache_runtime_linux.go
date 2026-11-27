//go:build linux

package resourceguard

import (
	"encoding/json"
	"fmt"
)

// 只读运行态拓扑。出生completion仍调用splitPlaced核精确Pinitial。
// 原quota已写后ack/完成未知时，仅给同源恢复展示精确阶段；不授予普通helper/预算资格，
// 所有实际消费者继续经过checkNormalQuotaResourceLocked拒pending或未fsync。
func normalSplitRuntimePlacedLocked(s *lockedState, history *record, p NormalSplitTopologyPolicy, current NormalSplitTopologySnapshot) error {
	if p.ProtocolVersion != 5 || current.Private == nil || current.Private.MemoryMaxBytes == p.PrivateMemoryMaxBytes {
		return splitPlaced(p, current)
	}
	if s == nil || history == nil || history.validate(current.Identity) != nil || history.NormalSplitQuota == nil ||
		history.NormalSplitQuota.ProtocolVersion != 3 || current.Private.MemoryMaxBytes < p.PrivateBaseFloorBytes {
		return fmt.Errorf("runtime private P lacks original cache quota reference")
	}
	ref := history.NormalSplitQuota
	v, count, w, e := normalSplitQuotaRead(s, normalSplitQuotaCommandKey(ref.Command))
	if e != nil || count == 0 || v.CacheAllocation == nil || v.CacheAllocation.PrivateBaseFloorBytes != p.PrivateBaseFloorBytes ||
		w.SHA[0] != ref.IntentSHA256 || normalSplitQuotaCommandKey(v.Command) != normalSplitQuotaCommandKey(ref.Command) {
		return fmt.Errorf("runtime P changed original quota source")
	}
	iraw, has, e := s.readPhysicalFile(normalSplitIntentName)
	if e != nil || !has || v.SplitIntentSHA256 != physicalDigest(iraw) {
		return fmt.Errorf("runtime P lost split intent")
	}
	craw, has, e := s.readPhysicalFile(normalSplitCompleteName)
	if e != nil || !has || v.SplitCompletionSHA256 != physicalDigest(craw) {
		return fmt.Errorf("runtime P lost split completion")
	}
	var intent normalSplitIntent
	if json.Unmarshal(iraw, &intent) != nil || intent.Policy != p {
		return fmt.Errorf("runtime P changed trusted policy")
	}
	done := count - 1
	if done > 3 {
		done = 3
	}
	if normalSplitCacheQuotaMatches(v, current, done) != nil && (done >= 3 || normalSplitCacheQuotaMatches(v, current, done+1) != nil) {
		return fmt.Errorf("runtime P is outside exact retained phase")
	}
	runtime := p
	runtime.PrivateMemoryMaxBytes = current.Private.MemoryMaxBytes
	return splitPlaced(runtime, current)
}
