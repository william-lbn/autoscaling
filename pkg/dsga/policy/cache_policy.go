package policy

import (
	"fmt"
	"math"
	"slices"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// CacheTarget is an intent vector from the immutable allocation qualification.
// The owner still proves its exact physical limits before beginning the edge.
type CacheTarget struct {
	ID            string         `json:"id"`
	SharedBuffers uint32         `json:"shared_buffers"`
	LFCLimitBytes control.Uint64 `json:"lfc_limit_bytes"`
}

type CacheEdge struct {
	From string `json:"from"`
	To   string `json:"to"`
}

type CacheConfig struct {
	Targets                 []CacheTarget `json:"targets"`
	Edges                   []CacheEdge   `json:"edges"`
	SampleIntervalSeconds   uint          `json:"sample_interval_seconds"`
	MaximumSampleGapSeconds uint          `json:"maximum_sample_gap_seconds"`
	GrowWindowSeconds       uint          `json:"grow_window_seconds"`
	ShrinkWindowSeconds     uint          `json:"shrink_window_seconds"`
	CooldownSeconds         uint          `json:"cooldown_seconds"`
	UseLimitPermille        uint16        `json:"use_limit_permille"`
	NormalGuardPermille     uint16        `json:"normal_guard_permille"`
}

func (c CacheConfig) Validate() error {
	if len(c.Targets) < 2 || len(c.Targets) > 32 || len(c.Edges) < 2 || len(c.Edges) > 128 ||
		c.SampleIntervalSeconds == 0 || c.SampleIntervalSeconds > 60 || c.MaximumSampleGapSeconds < c.SampleIntervalSeconds ||
		c.MaximumSampleGapSeconds > 300 || c.GrowWindowSeconds < c.SampleIntervalSeconds || c.GrowWindowSeconds > 3600 ||
		c.ShrinkWindowSeconds <= c.GrowWindowSeconds || c.ShrinkWindowSeconds > 86400 ||
		c.CooldownSeconds < c.SampleIntervalSeconds || c.CooldownSeconds > 86400 ||
		c.UseLimitPermille == 0 || c.UseLimitPermille > 1000 || c.NormalGuardPermille == 0 || c.NormalGuardPermille > 1000 {
		return fmt.Errorf("invalid fixed-cache policy")
	}
	targets := make(map[string]CacheTarget, len(c.Targets))
	vectors := make(map[[2]uint64]bool, len(c.Targets))
	for _, target := range c.Targets {
		vector := [2]uint64{uint64(target.SharedBuffers), uint64(target.LFCLimitBytes)}
		if control.ValidateID(target.ID, "cache target") != nil || target.SharedBuffers < 16 ||
			target.SharedBuffers > math.MaxInt32/2 || target.LFCLimitBytes > math.MaxInt64 ||
			target.LFCLimitBytes%(1<<20) != 0 || targets[target.ID].ID != "" || vectors[vector] {
			return fmt.Errorf("invalid or duplicate fixed-cache intent vector")
		}
		targets[target.ID], vectors[vector] = target, true
	}
	edges := make(map[CacheEdge]bool, len(c.Edges))
	for _, edge := range c.Edges {
		from, to := targets[edge.From], targets[edge.To]
		if from.ID == "" || to.ID == "" || from.SharedBuffers == to.SharedBuffers || edges[edge] {
			return fmt.Errorf("cache edge requires independent same-capacity qualification and an implemented buffer transition")
		}
		edges[edge] = true
	}
	for edge := range edges {
		if !edges[CacheEdge{From: edge.To, To: edge.From}] {
			return fmt.Errorf("cache qualification is missing a return edge")
		}
	}
	return nil
}

type CacheSample struct {
	lfc                   lfcSampleBinding
	At                    time.Time
	Instance              control.Instance
	CapacityGeneration    control.Uint64
	LFCGeneration         control.Uint64
	Current               CacheTarget
	SharedDemandBytes     control.Uint64
	MissedSharedWorkBytes control.Uint64
	NormalCurrent         control.Uint64
	NormalMax             control.Uint64
	AdmissionOpen         bool
	WorkIdle              bool
}

type CacheEngine struct {
	config          CacheConfig
	targets         map[string]CacheTarget
	last            *CacheSample
	watermark       time.Time
	accepted        time.Time
	windowStartedAt time.Time
	proposed        CacheEdge
}

func NewCache(c CacheConfig) (*CacheEngine, error) {
	if err := c.Validate(); err != nil {
		return nil, err
	}
	c.Targets = slices.Clone(c.Targets)
	c.Edges = slices.Clone(c.Edges)
	targets := make(map[string]CacheTarget, len(c.Targets))
	for _, target := range c.Targets {
		targets[target.ID] = target
	}
	return &CacheEngine{config: c, targets: targets}, nil
}

func (e *CacheEngine) Reset() {
	e.last, e.windowStartedAt, e.proposed = nil, time.Time{}, CacheEdge{}
}

func (e *CacheEngine) Accepted(at time.Time) {
	e.Reset()
	e.accepted = at
}

func (e *CacheEngine) covers(target CacheTarget, sample CacheSample) bool {
	// The two sketches can overlap. Size each cache from its own signal.
	return sample.SharedDemandBytes <= threshold(control.Uint64(target.SharedBuffers)*8192, e.config.UseLimitPermille, false) &&
		sample.MissedSharedWorkBytes <= threshold(target.LFCLimitBytes, e.config.UseLimitPermille, false)
}

// CacheEvaluation records the branch actually taken. It is never an admission
// token. Its zero value means no evaluation was performed.
type CacheEvaluation struct {
	Reason                       string
	TargetBuffers                uint32
	TargetLFCBytes               uint64
	WindowMillis, RequiredMillis int64
	WindowReset                  bool
}

func (e *CacheEngine) Evaluate(now time.Time, s CacheSample) (CacheEdge, bool, error) {
	edge, selected, _, err := e.EvaluateObserved(now, s)
	return edge, selected, err
}

// EvaluateObserved advances the engine exactly once. No second pass over an
// updated watermark or synthetic sample is needed to explain a no-op.
func (e *CacheEngine) EvaluateObserved(now time.Time, s CacheSample) (CacheEdge, bool, CacheEvaluation, error) {
	var obs CacheEvaluation
	if s.At.IsZero() || s.At.After(now) || now.Sub(s.At) > time.Duration(e.config.MaximumSampleGapSeconds)*time.Second ||
		!s.At.After(e.watermark) || now.Before(e.accepted) || s.Instance.Validate() != nil || s.CapacityGeneration == 0 ||
		!s.validLFCBinding() || s.Current.ID == "" || e.targets[s.Current.ID] != s.Current || s.NormalMax == 0 || s.NormalCurrent > s.NormalMax {
		e.Reset()
		obs.Reason = "invalid_sample"
		return CacheEdge{}, false, obs, fmt.Errorf("fixed-cache sample lacks fresh exact vector or current physical limits")
	}
	e.watermark = s.At
	if !s.AdmissionOpen {
		e.Reset()
		obs.Reason = "admission_closed"
		return CacheEdge{}, false, obs, nil
	}
	if before := e.last; before == nil || s.At.Sub(before.At) > time.Duration(e.config.MaximumSampleGapSeconds)*time.Second ||
		before.Instance != s.Instance || before.CapacityGeneration != s.CapacityGeneration ||
		before.LFCGeneration != s.LFCGeneration || before.lfc.lineage != s.lfc.lineage ||
		before.Current != s.Current || before.NormalMax != s.NormalMax {
		obs.WindowReset = true
		e.Reset()
	}
	e.last = &s
	var wanted CacheEdge
	targetCost := uint64(math.MaxUint64)
	sufficient := e.covers(s.Current, s)
	currentCost := cacheCost(s.Current)
	room := s.NormalCurrent < threshold(s.NormalMax, e.config.NormalGuardPermille, true)
	var blockedByGuard, busy bool
	for _, edge := range e.config.Edges {
		if edge.From != s.Current.ID {
			continue
		}
		target := e.targets[edge.To]
		cost := cacheCost(target)
		if !e.covers(target, s) {
			continue
		}
		if cost < currentCost && !s.WorkIdle {
			busy = true
			continue
		}
		if sufficient && cost >= currentCost {
			continue
		}
		if !sufficient && !room && cost >= currentCost {
			blockedByGuard = true
			continue
		}
		if cost < targetCost || cost == targetCost && edge.To < wanted.To {
			wanted, targetCost = edge, cost
		}
	}
	if wanted != e.proposed {
		e.proposed, e.windowStartedAt = wanted, s.At
	}
	if wanted.To == "" {
		switch {
		case blockedByGuard:
			obs.Reason = "normal_guard"
		case busy:
			obs.Reason = "busy_shrink"
		case sufficient:
			obs.Reason = "covered"
		default:
			obs.Reason = "no_qualified_edge"
		}
		return CacheEdge{}, false, obs, nil
	}
	target := e.targets[wanted.To]
	obs.TargetBuffers, obs.TargetLFCBytes = target.SharedBuffers, uint64(target.LFCLimitBytes)
	window := e.config.GrowWindowSeconds
	if targetCost < currentCost {
		window = e.config.ShrinkWindowSeconds
	}
	obs.WindowMillis = s.At.Sub(e.windowStartedAt).Milliseconds()
	obs.RequiredMillis = (time.Duration(window) * time.Second).Milliseconds()
	if s.At.Sub(e.windowStartedAt) < time.Duration(window)*time.Second {
		obs.Reason = "window"
		return CacheEdge{}, false, obs, nil
	}
	if !e.accepted.IsZero() && now.Sub(e.accepted) < time.Duration(e.config.CooldownSeconds)*time.Second {
		obs.Reason = "cooldown"
		return CacheEdge{}, false, obs, nil
	}
	obs.Reason = "selected"
	return wanted, true, obs, nil
}

func cacheCost(v CacheTarget) uint64 {
	return uint64(v.SharedBuffers)*8192 + uint64(v.LFCLimitBytes)
}
