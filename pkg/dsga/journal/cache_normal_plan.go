package journal

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"reflect"
)

const MaxCacheNormalCommandBytes = 64 * 1024

// NormalCacheCommand validates a saved original PAN body against the same parent
// Plan and native WAL. It never derives a new command after a possible effect.
func (o Operation) NormalCacheCommand(s Step) (resourceguard.NormalQuotaEnvelope, error) {
	var v resourceguard.NormalQuotaEnvelope
	p := o.AllocationPlan
	if p == nil || p.ProtocolVersion != 2 || (s.Action != ReserveCacheNormal && s.Action != SettleCacheNormal) || len(s.Command) == 0 || json.Unmarshal(s.Command, &v) != nil || v.ProtocolVersion != 3 || v.PGRequest != o.Request {
		return v, fmt.Errorf("missing original allocation PAN command")
	}
	if s.Action == ReserveCacheNormal {
		expected, e := p.ReserveNormalEnvelope(s.Ordinal)
		if e != nil || !reflect.DeepEqual(expected, v) {
			return v, fmt.Errorf("PAN peak changed original frozen baseline")
		}
		return v, nil
	}
	expected, e := p.RootQuotaCommand(true)
	if e != nil || v.Phase != "cache-settle-exact" || !reflect.DeepEqual(expected, v.Command) || !reflect.DeepEqual(v.PGFence, p.NormalOrigin.Fence) {
		return v, fmt.Errorf("PAN settle changed original Root or PG baseline")
	}
	var after *Step
	var native *control.ControlResponse
	for i := range o.Steps {
		prior := &o.Steps[i]
		if prior.Ordinal >= s.Ordinal {
			break
		}
		if prior.Action == RepartitionLFCAfter {
			after = prior
		}
		if prior.Action == ResizePG && o.Request.Kind == control.Grow || prior.Action == ReleasePG && o.Request.Kind == control.Shrink {
			var a struct {
				ProtocolVersion uint32                  `json:"protocol_version"`
				Fence           control.FenceResponse   `json:"issuer_fence"`
				Response        control.ControlResponse `json:"response"`
			}
			if prior.Phase != Settled || prior.Observation == nil || prior.Observation.Result != Completed || control.UnmarshalObject(prior.Observation.Data, &a) != nil || a.ProtocolVersion != 1 {
				return v, fmt.Errorf("PAN settle has no original PG completion")
			}
			native = &a.Response
		}
	}
	if after == nil || after.Phase != Settled || after.Observation == nil || after.Observation.Result != Completed || native == nil || v.PGResponse == nil || !reflect.DeepEqual(*native, *v.PGResponse) {
		return v, fmt.Errorf("PAN settle lost original native WAL predecessors")
	}
	lfc, e := o.LFCCommand(*after)
	if e != nil || v.CacheQuota == nil || v.CacheQuota.LFCRequest != lfc || !v.CacheQuota.LFCObserved.AppliedFor(lfc) {
		return v, fmt.Errorf("PAN settle LFC differs from original applied ordinal")
	}
	return v, v.Validate()
}

func (o Operation) validateCacheNormalStep(s Step) error {
	if o.AllocationPlan == nil || o.AllocationPlan.ProtocolVersion != 2 {
		return fmt.Errorf("PAN action needs exact allocation plan")
	}
	if s.Phase == Planned {
		return nil
	}
	v, e := o.NormalCacheCommand(s)
	if e != nil {
		return e
	}
	if s.TargetID != o.Request.Key.Instance.ComputeInstanceID || s.DispatchedBy == nil || s.DispatchedBy.Epoch != v.Command.IssuerEpoch {
		return fmt.Errorf("PAN dispatch changed original issuer or target")
	}
	if s.Phase == Settled {
		var fact resourceguard.NormalQuotaEvidence
		if s.Observation == nil || s.Observation.Result != Completed || json.Unmarshal(s.Observation.Data, &fact) != nil || o.AllocationPlan.MatchNormalQuota(v, fact) != nil {
			return fmt.Errorf("PAN completion lacks complete original actual resource evidence")
		}
	}
	return nil
}

func (o Operation) SettledCacheNormalEnvelope() (resourceguard.NormalQuotaEnvelope, error) {
	for _, s := range o.Steps {
		if s.Action == SettleCacheNormal {
			if s.Phase != Settled || o.validateCacheNormalStep(s) != nil {
				return resourceguard.NormalQuotaEnvelope{}, fmt.Errorf("original PAN settle is not durably completed")
			}
			return o.NormalCacheCommand(s)
		}
	}
	return resourceguard.NormalQuotaEnvelope{}, fmt.Errorf("original PAN settle absent")
}

func completeCacheNormalCommand(requestHash string, s Step) bool {
	if (s.Action != ReserveCacheNormal && s.Action != SettleCacheNormal) || s.DispatchedBy == nil || s.DispatchedBy.Validate() != nil || len(s.Command) <= MaxCommandBytes || len(s.Command) > MaxCacheNormalCommandBytes || control.ValidateJSON(s.Command, MaxCacheNormalCommandBytes, 2048) != nil {
		return false
	}
	var v resourceguard.NormalQuotaEnvelope
	if json.Unmarshal(s.Command, &v) != nil || v.ProtocolVersion != 3 || v.Command.IssuerEpoch != s.DispatchedBy.Epoch || s.TargetID != v.PGRequest.Key.Instance.ComputeInstanceID || (s.Action == ReserveCacheNormal && v.Phase != "cache-reserve-peak") || (s.Action == SettleCacheNormal && v.Phase != "cache-settle-exact") {
		return false
	}
	digest, e := RequestDigest(v.PGRequest)
	return e == nil && digest == requestHash
}
