package journal

import (
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
)

// 只给完整原缓存Finalize v2留出冻结Plan的空间；旧命令/节点/整个账本上界不变。
const MaxCacheFinalizationCommandBytes = 32 * 1024

func completeCacheFinalizationCommand(requestHash string, s Step) bool {
	if s.Action != FinalizeBudget && s.Action != RecoverFinalization || s.DispatchedBy == nil || s.DispatchedBy.Validate() != nil || len(s.Command) <= MaxCommandBytes || len(s.Command) > MaxCacheFinalizationCommandBytes {
		return false
	}
	if control.ValidateJSON(s.Command, MaxCacheFinalizationCommandBytes, 2048) != nil {
		return false
	}
	var c budget.FinalizationCommand
	if json.Unmarshal(s.Command, &c) != nil || c.ProtocolVersion != 2 || c.AllocationPlan == nil || c.Validate() != nil {
		return false
	}
	hash, e := RequestDigest(c.Finalized.Request)
	epoch := c.Finalized.IssuerEpoch
	if c.Finalized.SettlementEpoch != 0 {
		epoch = c.Finalized.SettlementEpoch
	}
	return e == nil && hash == requestHash && s.TargetID == c.Finalized.Request.Key.Instance.ComputeInstanceID && epoch == s.DispatchedBy.Epoch
}
