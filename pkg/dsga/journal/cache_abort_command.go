package journal

import (
	"encoding/json"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
)

const MaxCacheAbortCommandBytes = 32 * 1024

func completeCacheAbortCommand(requestHash string, s Step) bool {
	if s.Action != AbortReconcile || s.DispatchedBy == nil || s.DispatchedBy.Validate() != nil || len(s.Command) <= MaxCommandBytes || len(s.Command) > MaxCacheAbortCommandBytes || control.ValidateJSON(s.Command, MaxCacheAbortCommandBytes, 2048) != nil {
		return false
	}
	var c budget.ReconciledAbortCommand
	if json.Unmarshal(s.Command, &c) != nil || c.ProtocolVersion != 2 || c.AllocationPlan == nil || c.ValidateFor(s.DispatchedBy.Epoch) != nil || s.TargetID != c.Capacity.Request.Key.Instance.ComputeInstanceID {
		return false
	}
	hash, e := RequestDigest(c.Capacity.Request)
	return e == nil && hash == requestHash
}
