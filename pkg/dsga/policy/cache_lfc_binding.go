package policy

import (
	"fmt"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// PostgreSQL starts the controlled file cache at (generation, sequence) =
// (0, 0). Enabling it can advance only the sequence. Neither counter proves
// whether an intent exists. Bind the current native record to ONE sample.
type lfcLineage struct {
	epoch, generation, sequence control.Uint64
	phase                       string
	original                    control.Key
}

type lfcSampleBinding struct {
	lineage  lfcLineage
	instance control.Instance
	capacity control.Uint64
	target   CacheTarget
	at       time.Time
}

// BindLFC consumes the existing GET observation. No grant, physical release,
// fallback generation or second network read is implied by a successful bind.
func (s *CacheSample) BindLFC(f control.LFCAllocationResponse, epoch control.Uint64) error {
	s.lfc, s.LFCGeneration = lfcSampleBinding{}, 0
	o := f.Observed
	if epoch == 0 || f.Disposition != "observed" || f.ValidateFor(s.Instance) != nil ||
		o.IssuerFloorEpoch != epoch || o.CapacityGeneration != s.CapacityGeneration ||
		!o.Controlled || o.PrewarmActive || s.Current.ID == "" || s.Current.LFCLimitBytes != o.SharedLimitBytes {
		return fmt.Errorf("fixed-cache sample lacks matching native file cache observation")
	}
	line := lfcLineage{epoch: epoch, generation: o.LFCGeneration, sequence: o.LFCSequence, phase: f.Phase}
	switch f.Phase {
	case "bootstrap_closed":
		if o.LFCGeneration != 0 || o.LFCSequence != 0 {
			return fmt.Errorf("cold file cache carries an unexpected allocation history")
		}
	case "applied":
		if f.Original == nil || !f.AppliedFor(*f.Original) {
			return fmt.Errorf("file cache does not confirm its current original allocation")
		}
		line.original = f.Original.Key
	default:
		return fmt.Errorf("file cache observation is not stable")
	}
	s.LFCGeneration = o.LFCGeneration
	s.lfc = lfcSampleBinding{lineage: line, instance: s.Instance, capacity: s.CapacityGeneration, target: s.Current, at: s.At}
	return nil
}

func (s CacheSample) validLFCBinding() bool {
	b := s.lfc
	if b.lineage.epoch == 0 {
		// Existing callers without a native record cannot assert generation zero.
		return s.LFCGeneration != 0
	}
	return b.instance == s.Instance && b.at.Equal(s.At) && b.capacity == s.CapacityGeneration &&
		b.target == s.Current && b.lineage.generation == s.LFCGeneration
}
