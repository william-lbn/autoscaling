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

func (e *CacheEngine) Evaluate(now time.Time, s CacheSample) (CacheEdge, bool, error) {
	if s.At.IsZero() || s.At.After(now) || now.Sub(s.At) > time.Duration(e.config.MaximumSampleGapSeconds)*time.Second ||
		!s.At.After(e.watermark) || now.Before(e.accepted) || s.Instance.Validate() != nil || s.CapacityGeneration == 0 ||
		s.LFCGeneration == 0 || s.Current.ID == "" || e.targets[s.Current.ID] != s.Current || s.NormalMax == 0 || s.NormalCurrent > s.NormalMax {
		e.Reset()
		return CacheEdge{}, false, fmt.Errorf("fixed-cache sample lacks fresh exact vector or current physical limits")
	}
	e.watermark = s.At
	if !s.AdmissionOpen {
		e.Reset()
		return CacheEdge{}, false, nil
	}
	if before := e.last; before == nil || s.At.Sub(before.At) > time.Duration(e.config.MaximumSampleGapSeconds)*time.Second ||
		before.Instance != s.Instance || before.CapacityGeneration != s.CapacityGeneration ||
		before.LFCGeneration != s.LFCGeneration || before.Current != s.Current || before.NormalMax != s.NormalMax {
		e.Reset()
	}
	e.last = &s
	var wanted CacheEdge
	targetCost := uint64(math.MaxUint64)
	sufficient := e.covers(s.Current, s)
	currentCost := cacheCost(s.Current)
	room := s.NormalCurrent < threshold(s.NormalMax, e.config.NormalGuardPermille, true)
	for _, edge := range e.config.Edges {
		if edge.From != s.Current.ID {
			continue
		}
		target := e.targets[edge.To]
		cost := cacheCost(target)
		if !e.covers(target, s) || cost < currentCost && !s.WorkIdle || sufficient && cost >= currentCost ||
			!sufficient && !room && cost >= currentCost {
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
		return CacheEdge{}, false, nil
	}
	window := e.config.GrowWindowSeconds
	if targetCost < currentCost {
		window = e.config.ShrinkWindowSeconds
	}
	if s.At.Sub(e.windowStartedAt) < time.Duration(window)*time.Second ||
		!e.accepted.IsZero() && now.Sub(e.accepted) < time.Duration(e.config.CooldownSeconds)*time.Second {
		return CacheEdge{}, false, nil
	}
	return wanted, true, nil
}

func cacheCost(v CacheTarget) uint64 {
	return uint64(v.SharedBuffers)*8192 + uint64(v.LFCLimitBytes)
}
