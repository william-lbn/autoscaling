package agent

import (
	"time"

	"github.com/neondatabase/autoscaling/pkg/dsga/owner"
	"go.uber.org/zap"
)

// One instance per worker.Run. Keep only the last outcome, never a request,
// SQL text, workload identifiers, or raw error. Grouping is per owner session.
type cacheLogState struct {
	selection        string
	desired, applied uint64
	last             cacheLogKey
	lastAt           time.Time
}
type cacheLogKey struct {
	stage, reason, code  string
	buffers              uint32
	lfc                  uint64
	generation, revision uint64
}

func (s *cacheLogState) observe(log *zap.Logger, tick owner.Tick) {
	if r := tick.RuntimeSelection; r != nil {
		if r.State != s.selection || uint64(r.DesiredGeneration) != s.desired || uint64(r.AppliedGeneration) != s.applied {
			s.selection, s.desired, s.applied = r.State, uint64(r.DesiredGeneration), uint64(r.AppliedGeneration)
			log.Info("DSGA owner selection status", zap.String("state", s.selection), zap.Uint64("desired_generation", s.desired), zap.Uint64("applied_generation", s.applied))
		}
	}
	d := tick.Cache
	if d == nil {
		return
	}
	v, e := d.Sample, d.Evaluation
	code := ""
	if d.Failed && tick.Err != nil {
		code = dsgaOwnerFailureCode(tick.Err)
	}
	key := cacheLogKey{d.Stage, e.Reason, code, e.TargetBuffers, e.TargetLFCBytes, uint64(v.CapacityGeneration), s.applied}
	now := time.Now()
	// Transitions are visible immediately. Bound steady-state volume, including
	// repeated failures. The sample timestamp comes from PG, not this log clock.
	if key == s.last && now.Sub(s.lastAt) < time.Minute && !e.WindowReset {
		return
	}
	s.last, s.lastAt = key, now
	fields := []zap.Field{zap.String("stage", d.Stage), zap.String("reason", e.Reason),
		zap.String("code", code), zap.Uint64("applied_generation", s.applied)}
	if e.Reason != "" {
		fields = append(fields, zap.Uint64("capacity_generation", uint64(v.CapacityGeneration)),
			zap.Uint64("lfc_generation", uint64(v.LFCGeneration)), zap.Uint32("buffers", v.Current.SharedBuffers),
			zap.Uint64("lfc_bytes", uint64(v.Current.LFCLimitBytes)), zap.Uint64("hit_bytes", uint64(v.SharedDemandBytes)),
			zap.Uint64("miss_bytes", uint64(v.MissedSharedWorkBytes)), zap.Uint64("normal_bytes", uint64(v.NormalCurrent)),
			zap.Uint64("normal_limit_bytes", uint64(v.NormalMax)), zap.Bool("admission_open", v.AdmissionOpen),
			zap.Bool("work_idle", v.WorkIdle), zap.Uint32("target_buffers", e.TargetBuffers), zap.Uint64("target_lfc_bytes", e.TargetLFCBytes),
			zap.Bool("window_reset", e.WindowReset), zap.Int64("elapsed_ms", e.WindowMillis), zap.Int64("required_ms", e.RequiredMillis))
		if !v.At.IsZero() {
			fields = append(fields, zap.Int64("sample_unix_us", v.At.UnixMicro()))
		}
	}
	log.Info("DSGA fixed-cache observation", fields...)
}
