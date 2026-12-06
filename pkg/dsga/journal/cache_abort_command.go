package journal

import (
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
)

const MaxCacheAbortCommandBytes = 32 * 1024

func completeCacheAbortCommand(requestHash string, s Step) bool {
	return cacheAbortCommandLimit(requestHash, s) != 0
}

func cacheAbortCommandLimit(requestHash string, s Step) int {
	if s.Action != AbortReconcile || s.DispatchedBy == nil || s.DispatchedBy.Validate() != nil || len(s.Command) > budget.MaxCacheAbortBeforePGCommandBytes || control.ValidateJSON(s.Command, budget.MaxCacheAbortBeforePGCommandBytes, 16384) != nil {
		return 0
	}
	var c budget.ReconciledAbortCommand
	if json.Unmarshal(s.Command, &c) != nil || (c.ProtocolVersion != 2 && c.ProtocolVersion != 3) || c.AllocationPlan == nil || c.ValidateFor(s.DispatchedBy.Epoch) != nil || s.TargetID != c.Capacity.Request.Key.Instance.ComputeInstanceID {
		return 0
	}
	hash, e := RequestDigest(c.Capacity.Request)
	if e != nil || hash != requestHash {
		return 0
	}
	if c.ProtocolVersion == 3 {
		return budget.MaxCacheAbortBeforePGCommandBytes
	}
	if len(s.Command) <= MaxCommandBytes || control.ValidateJSON(s.Command, MaxCacheAbortCommandBytes, 2048) != nil {
		return 0
	}
	return MaxCacheAbortCommandBytes
}
