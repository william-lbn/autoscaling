package runtimeselection

import (
	"fmt"
	"regexp"

	"github.com/neondatabase/autoscaling/pkg/dsga/policy"
)

var cacheStorageID = regexp.MustCompile("^[0-9a-f]{32}$")

// CachePolicySelection binds demand observations to the frozen storage branch.
// Targets still require the separately signed fixed-VM allocation source.
type CachePolicySelection struct {
	TenantID               string             `json:"tenant_id"`
	TimelineID             string             `json:"timeline_id"`
	RequestDeadlineSeconds uint               `json:"request_deadline_seconds"`
	Policy                 policy.CacheConfig `json:"policy"`
}

func (c CachePolicySelection) Validate() error {
	if !cacheStorageID.MatchString(c.TenantID) || !cacheStorageID.MatchString(c.TimelineID) ||
		c.RequestDeadlineSeconds < 60 || c.RequestDeadlineSeconds > 3600 {
		return fmt.Errorf("automatic cache policy needs its frozen storage branch and a bounded request")
	}
	return c.Policy.Validate()
}

func WithAutomaticCachePolicy(original Selection, config CachePolicySelection) (Selection, error) {
	if original.Validate() != nil || original.ProtocolVersion != 2 || original.SuspensionOperation != "" || config.Validate() != nil {
		return Selection{}, fmt.Errorf("automatic cache policy requires the original fixed allocation selection")
	}
	copy := config
	copy.Policy.Targets = append([]policy.CacheTarget(nil), config.Policy.Targets...)
	copy.Policy.Edges = append([]policy.CacheEdge(nil), config.Policy.Edges...)
	original.ProtocolVersion = 3
	original.CacheAutomatic = &copy
	return original, original.Validate()
}
