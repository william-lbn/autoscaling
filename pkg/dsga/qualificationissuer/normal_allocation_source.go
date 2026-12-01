package qualificationissuer

import (
	"encoding/json"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
	"math"
	"reflect"
)

// 仅由受保护发行/profile配置选择业务目标；没有P/A/N/Outside/Host预算输入。
// 这个装配器不认证调用者，不代替Issuer原capture/Create/UID与不可变来源校验。
type NormalAllocationIntent struct {
	ID            string         `json:"id"`
	VMMemoryBytes control.Uint64 `json:"vm_memory_bytes"`
	Buffers       uint32         `json:"buffers"`
	LFCLimitBytes control.Uint64 `json:"lfc_limit_bytes"`
}
type NormalAllocationEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

// BuildNormalAllocationQualification消费原Root实际Artifact2和原immutable Base。
// N0/LFC0冷启动项保持完整父N，不把首次接线前的高P/A当已释放；其它N只由同源
// P0/四数组/helper/F/counter算出。每条边继续支付完整父峰值，任何未知不在此清账。
func BuildNormalAllocationQualification(a resourceguard.GuestQualificationArtifact, source budget.QualificationSource, base budget.PlatformQualification, intents []NormalAllocationIntent, edges []NormalAllocationEdge) (budget.AllocationQualification, error) {
	var zero budget.AllocationQualification
	if a.Validate() != nil || a.ProtocolVersion != 2 || a.CacheSource == nil || source.Validate() != nil || base.Validate() != nil ||
		base.Identity != a.Identity || base.Incarnation != a.Incarnation || base.RootBootstrapSHA256 != a.RootBootstrapSHA256 ||
		len(intents) == 0 || len(intents) > 32 || len(edges) > 128 || a.CurrentLimits.OutsideUpperBytes < a.Outside.TotalBytes {
		return zero, fmt.Errorf("normal allocation requires original full Artifact2 and immutable Base")
	}
	c := a.CacheSource
	q := budget.AllocationQualification{ProtocolVersion: 3, VMUID: a.Identity.VMUID, Incarnation: a.Incarnation, Base: source, HoldUntilExplicitSettlement: true}
	byID := map[string]budget.QualifiedAllocation{}
	byVM := map[control.Uint64]bool{}
	seenVector := map[[3]uint64]bool{}
	var previous control.Uint64
	for _, intent := range intents {
		if control.ValidateID(intent.ID, "cache allocation") != nil || intent.VMMemoryBytes < previous || intent.VMMemoryBytes < a.MinimumVMBytes ||
			intent.VMMemoryBytes > a.MaximumVMBytes || (intent.VMMemoryBytes-a.MinimumVMBytes)%a.BlockBytes != 0 {
			return zero, fmt.Errorf("cache targets differ from exact original VM geometry")
		}
		previous = intent.VMMemoryBytes
		if _, ok := byID[intent.ID]; ok {
			return zero, fmt.Errorf("duplicate cache allocation ID")
		}
		vector := [3]uint64{uint64(intent.VMMemoryBytes), uint64(intent.Buffers), uint64(intent.LFCLimitBytes)}
		if seenVector[vector] {
			return zero, fmt.Errorf("duplicate cache business vector")
		}
		seenVector[vector] = true
		parent, e := base.Target(intent.VMMemoryBytes)
		if e != nil {
			return zero, e
		}
		limits := a.CurrentLimits
		limits.MemoryMaxBytes = parent.Limits.MemoryMaxBytes
		if !reflect.DeepEqual(limits, parent.Limits) {
			return zero, fmt.Errorf("Base changes another original Guest budget domain")
		}
		quote, e := a.CacheNormalBudget(intent.Buffers, intent.LFCLimitBytes)
		if e != nil {
			return zero, e
		}
		limits = parent.Limits
		limits.HugePools = append([]resourceguard.HugePool(nil), limits.HugePools...)
		limits.MemoryMaxBytes = quote.NormalMemoryMaxBytes
		cold := intent.Buffers == c.MinimumBuffers && intent.LFCLimitBytes == 0
		if cold {
			limits.MemoryMaxBytes = parent.Limits.MemoryMaxBytes
		}
		if limits.MemoryMaxBytes > parent.Limits.MemoryMaxBytes {
			return zero, fmt.Errorf("cache target exceeds original full normal commitment")
		}
		byVM[intent.VMMemoryBytes] = byVM[intent.VMMemoryBytes] || cold
		target := budget.QualifiedAllocation{ID: intent.ID, VMMemoryBytes: intent.VMMemoryBytes, Buffers: intent.Buffers, LFCLimitBytes: intent.LFCLimitBytes,
			ArrayNormalUpperBytes: quote.ArraysMemoryMaxBytes, BackingProfileSHA256: c.NativePolicySHA256, Limits: limits,
			NormalPartition: &budget.NormalAllocationPartition{ProtocolVersion: 3, PrivateBaseFloorBytes: quote.PrivateBaseFloorBytes, PrivateMemoryMaxBytes: quote.PrivateMemoryMaxBytes,
				ForceUpperBytes: quote.ForceUpperBytes, CounterGapBytes: quote.CounterGapBytes, SourceSHA256: c.NormalSourceSHA256, SplitIntentSHA256: c.SplitIntentSHA256, SplitCompletionSHA256: c.SplitCompletionSHA256}}
		if e = target.Validate(); e != nil {
			return zero, e
		}
		byID[target.ID] = target
		q.Targets = append(q.Targets, target)
	}
	for _, cold := range byVM {
		if !cold {
			return zero, fmt.Errorf("each exact VM needs original N0/LFC0 bootstrap target")
		}
	}
	for _, edge := range edges {
		from, okFrom := byID[edge.From]
		to, okTo := byID[edge.To]
		if !okFrom || !okTo || edge.From == edge.To || from.VMMemoryBytes != to.VMMemoryBytes || from.Buffers == to.Buffers {
			return zero, fmt.Errorf("cache edge requires implemented same-VM SB transition")
		}
		parent, e := base.Target(from.VMMemoryBytes)
		if e != nil {
			return zero, e
		}
		p, arrays := from.NormalPartition.PrivateMemoryMaxBytes, from.ArrayNormalUpperBytes
		if to.NormalPartition.PrivateMemoryMaxBytes > p {
			p = to.NormalPartition.PrivateMemoryMaxBytes
		}
		if to.ArrayNormalUpperBytes > arrays {
			arrays = to.ArrayNormalUpperBytes
		}
		// 首次cold源同时保当前实际P/A，不能用更小的候选几何掩掉已存在硬cap。
		if from.Buffers == c.MinimumBuffers && from.LFCLimitBytes == 0 {
			if a.PrivateMemoryMaxBytes > p {
				p = a.PrivateMemoryMaxBytes
			}
			if a.ArraysMemoryMaxBytes > arrays {
				arrays = a.ArraysMemoryMaxBytes
			}
		}
		total := uint64(0)
		for _, n := range []control.Uint64{p, arrays, from.NormalPartition.ForceUpperBytes, from.NormalPartition.CounterGapBytes} {
			if uint64(n) > math.MaxInt64-total {
				return zero, fmt.Errorf("cache simultaneous peak overflows")
			}
			total += uint64(n)
		}
		if total > uint64(parent.Limits.MemoryMaxBytes) {
			return zero, fmt.Errorf("original full parent does not pay simultaneous P/A/F/counter peak")
		}
		q.Transitions = append(q.Transitions, budget.QualifiedAllocationTransition{From: edge.From, To: edge.To, PeakLimits: parent.Limits})
	}
	artifactSHA, e := canonicalGuestArtifactSHA(a)
	if e != nil {
		return zero, e
	}
	wire, e := json.Marshal(struct {
		ArtifactSHA256 string
		Base           budget.QualificationSource
		Targets        []budget.QualifiedAllocation
		Transitions    []budget.QualifiedAllocationTransition
	}{artifactSHA, source, q.Targets, q.Transitions})
	if e != nil {
		return zero, e
	}
	q.ReportID = "original-cache-v3-" + SHA256(wire)[:40]
	if e = q.MatchBase(source, base); e != nil {
		return zero, e
	}
	return q, nil
}

// capture在每次CREATE前后重算全部字段；不能只比较原artifact SHA而允许报告
// 手填更小N或跨Source的P0/F/counter。Report3旧q2行为由其原验证器继续处理。
func MatchNormalAllocationQualification(a resourceguard.GuestQualificationArtifact, q budget.AllocationQualification, base budget.PlatformQualification) error {
	if q.ProtocolVersion != 3 {
		return fmt.Errorf("normal cache Source requires allocation qualification3")
	}
	intents := make([]NormalAllocationIntent, 0, len(q.Targets))
	edges := make([]NormalAllocationEdge, 0, len(q.Transitions))
	for _, target := range q.Targets {
		intents = append(intents, NormalAllocationIntent{target.ID, target.VMMemoryBytes, target.Buffers, target.LFCLimitBytes})
	}
	for _, edge := range q.Transitions {
		edges = append(edges, NormalAllocationEdge{edge.From, edge.To})
	}
	expected, e := BuildNormalAllocationQualification(a, q.Base, base, intents, edges)
	if e != nil {
		return fmt.Errorf("allocation qualification original source: %w", e)
	}
	if !reflect.DeepEqual(expected, q) {
		return fmt.Errorf("allocation qualification differs from exact original cache source")
	}
	return nil
}

func qualificationNormalProtocolMatches(r Report, v resourceguard.View) error {
	a := v.GuestQualification
	if r.ProtocolVersion == 4 {
		if r.Scope != guestHugeReportScope || r.AllocationQualification != nil || r.GuestHugeHostSHA256 == "" || a == nil || a.GuestHugeRoot == nil ||
			a.CacheSource != nil || a.ProtocolVersion != 3 || a.Validate() != nil || v.NormalQuotaProtocolVersion != 1 || v.Actual.HugeArrayPools == nil {
			return fmt.Errorf("B3 requires original independent Guest, normal and Host producers")
		}
		return nil
	}
	if v.NormalQuotaProtocolVersion == 1 {
		if a != nil && a.ProtocolVersion != 1 || r.AllocationQualification != nil && r.AllocationQualification.ProtocolVersion == 3 {
			return fmt.Errorf("legacy Root cannot publish cache normal3 source")
		}
		return nil
	}
	if v.NormalQuotaProtocolVersion != 3 || a == nil || a.ProtocolVersion != 2 || a.CacheSource == nil || a.Validate() != nil || r.GuestArtifactSHA256 == "" {
		return fmt.Errorf("cache Root lacks explicit complete Artifact2")
	}
	if r.ProtocolVersion == 2 && r.AllocationQualification == nil {
		return nil
	} // 仍只是完整Base的原只读采集
	if r.ProtocolVersion != 3 || r.AllocationQualification == nil {
		return fmt.Errorf("cache Root requires original allocation report3")
	}
	return MatchNormalAllocationQualification(*a, *r.AllocationQualification, r.Qualification)
}
