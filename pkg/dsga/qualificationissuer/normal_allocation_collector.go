package qualificationissuer

import (
	"context"
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/budgetclaims"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"reflect"
	"time"
)

func (c CollectorConfig) validateCacheCollection() error {
	if c.ProtocolVersion == 1 || c.ProtocolVersion == 3 {
		if c.CacheAllocationBase != nil || c.CacheTargets != nil || c.CacheTransitions != nil {
			return fmt.Errorf("legacy collector cannot select cache allocation")
		}
		return nil
	}
	if c.ProtocolVersion != 2 || c.CacheAllocationBase == nil || c.CacheAllocationBase.Validate() != nil || len(c.CacheTargets) == 0 || len(c.CacheTargets) > 32 || len(c.CacheTransitions) > 128 {
		return fmt.Errorf("cache collector requires explicit immutable Base and bounded business vectors")
	}
	if c.PreviousQualification != nil && *c.PreviousQualification != *c.CacheAllocationBase {
		return fmt.Errorf("cache collector cannot substitute another usable-floor source")
	}
	vmTargets := map[control.Uint64]bool{}
	for _, target := range c.Targets {
		if target.NormalMemoryMaxBytes != 0 {
			return fmt.Errorf("cache collector cannot accept normal budget numbers")
		}
		vmTargets[target.VMMemoryBytes] = true
	}
	ids := map[string]bool{}
	var previous control.Uint64
	for _, target := range c.CacheTargets {
		if control.ValidateID(target.ID, "cache target") != nil || ids[target.ID] || !vmTargets[target.VMMemoryBytes] || target.VMMemoryBytes < previous || target.Buffers < 16 || target.LFCLimitBytes%(1<<20) != 0 {
			return fmt.Errorf("cache collector business targets differ from original VM selection")
		}
		ids[target.ID] = true
		previous = target.VMMemoryBytes
	}
	for _, edge := range c.CacheTransitions {
		if !ids[edge.From] || !ids[edge.To] || edge.From == edge.To {
			return fmt.Errorf("cache collector edge lacks original targets")
		}
	}
	return nil
}

// 沿既有CLI的Collect入口选择受保护v2配置；旧v1原文/路径不变。收集只读，
// 写Kube仍必须显式调用原PublishAllocation并经过同原Issuer的完整双capture。
func (c *Collector) Collect(ctx context.Context) (Collection, error) {
	if c == nil || c.config.Validate() != nil {
		return Collection{}, fmt.Errorf("collector fixed source unavailable")
	}
	if c.config.ProtocolVersion == 1 || c.config.ProtocolVersion == 3 {
		return c.collectBase(ctx)
	}
	return c.CollectNormalAllocation(ctx, *c.config.CacheAllocationBase, c.config.CacheTargets, c.config.CacheTransitions)
}

func (c *Collector) CollectNormalAllocation(ctx context.Context, source budget.QualificationSource, intents []NormalAllocationIntent, edges []NormalAllocationEdge) (Collection, error) {
	var zero Collection
	if c == nil || ctx == nil || ctx.Err() != nil || source.Validate() != nil {
		return zero, fmt.Errorf("original normal cache collector unavailable")
	}
	if c.config.ProtocolVersion == 3 || c.config.Validate() != nil || c.config.ProtocolVersion == 2 && (c.config.CacheAllocationBase == nil || *c.config.CacheAllocationBase != source) {
		return zero, fmt.Errorf("cache collector fixed original Base differs")
	}
	ctx, cancel := context.WithTimeout(ctx, time.Duration(c.config.TimeoutSeconds)*time.Second)
	defer cancel()
	claims, e := budgetclaims.New(c.core, c.config.Binding)
	if e != nil {
		return zero, e
	}
	base, e := claims.Qualification(ctx, source)
	if e != nil {
		return zero, &collectionFailure{"cache_original_base", e}
	}
	// 较小VM的usable floor只取这份同出生原Base，不从当前规格或cache回收量外推。
	original := *c
	original.config = c.config
	original.config.PreviousQualification = &source
	parent, bundle, proposed, e := original.gatherInputs(ctx)
	if e != nil {
		return zero, e
	}
	if parent.ProtocolVersion != 2 {
		return zero, fmt.Errorf("cache source requires original complete Host/Guest report2")
	}
	// Report3 proves the same full Base and additionally validates the exact
	// cache vectors and edges. Only collapse the nested reads for identical
	// qualifications. Keep the original independent proof for other cases.
	if !sameAllocationBase(parent.Qualification, base) {
		if _, e = original.confirmBase(ctx, parent, bundle, proposed); e != nil {
			return zero, e
		}
	}
	var linux struct {
		Artifact resourceguard.GuestQualificationArtifact `json:"artifact"`
	}
	if e = json.Unmarshal(bundle.LinuxArtifact, &linux); e != nil || linux.Artifact.Validate() != nil || linux.Artifact.ProtocolVersion != 2 {
		return zero, fmt.Errorf("original actual cache Artifact2 unavailable")
	}
	q, e := BuildNormalAllocationQualification(linux.Artifact, source, base, intents, edges)
	if e != nil {
		return zero, &collectionFailure{"cache_exact_source", e}
	}
	// Base本身不重造UID或预算。完整原Host/Guest证据保留，Issuer会再次核原来源。
	parent.Qualification = base
	report, e := NewAllocationReport(parent, source, q)
	if e != nil {
		return zero, e
	}
	bundle.Report, e = json.Marshal(report)
	if e != nil {
		return zero, e
	}
	proposed.ReportSHA256 = SHA256(bundle.Report)
	inspector, e := New(c.core, c.coord, c.vm, c.root, proposed)
	if e != nil {
		return zero, e
	}
	first, e := inspector.capture(ctx, report)
	if e != nil {
		return zero, &collectionFailure{"cache_capture_first", e}
	}
	last, e := inspector.capture(ctx, report)
	if e != nil {
		return zero, &collectionFailure{"cache_capture_second", e}
	}
	if first != last {
		return zero, &collectionFailure{"cache_capture_drift", fmt.Errorf("original cache/Host/Owner source changed")}
	}
	_, view, e := c.root.Read(ctx, c.config.Binding)
	if e != nil {
		return zero, &collectionFailure{"cache_final_source", e}
	}
	if view.GuestQualification == nil || view.GuestQualificationUnavailable != nil || view.GuestQualification.MatchView(view) != nil || !sameGuestArtifact(linux.Artifact, *view.GuestQualification) {
		return zero, &collectionFailure{"cache_final_source", fmt.Errorf("cache source changed after complete capture")}
	}
	return Collection{Bundle: bundle, ProposedIssuerConfig: proposed, SnapshotSHA256: last}, nil
}

func sameAllocationBase(gathered, protected budget.PlatformQualification) bool {
	return gathered.Validate() == nil && protected.Validate() == nil && reflect.DeepEqual(gathered, protected)
}
