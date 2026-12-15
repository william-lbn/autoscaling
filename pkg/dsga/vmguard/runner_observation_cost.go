package vmguard

import "time"

const compactDispatchInterval = 4 * time.Second

// RUSAGE_SELF counts Runner CPU, excluding the QEMU child. The meter only
// affects idle scheduling. Missing readings force a full publication.
type observationMeter interface {
	observationCPU() (uint32, time.Duration, bool)
}
type observationCost struct {
	meter observationMeter
	quota uint32
	start time.Duration
	at    time.Time
}

func (r *Runner) observationStart() observationCost {
	if r.birth.ProtocolVersion != 2 || r.birth.InitialMode == nil || !r.birth.InitialMode.FixedMemory {
		return observationCost{}
	}
	m, ok := r.initial.(observationMeter)
	if !ok {
		return observationCost{}
	}
	q, t, ok := m.observationCPU()
	if !ok || q == 0 || q > 1000 || t < 0 {
		return observationCost{}
	}
	return observationCost{meter: m, quota: q, start: t, at: time.Now()}
}

type publicationPace struct {
	quota     uint32
	previous  time.Time
	completed time.Time
}

func (p *publicationPace) clear() { *p = publicationPace{} }

// The fresh command/lease check still runs on every tick. A successful,
// idle publication may defer at most its next periodic publication if its
// process CPU cost exceeded 5% of the original VM group's entitlement
// or it consumed a full tick of wall time.
// A 4s interval at 500m allows 100ms; at 1000m it allows 200ms.
func (p *publicationPace) record(c observationCost, done time.Time) {
	p.clear()
	if c.meter == nil || c.quota == 0 || c.quota > 1000 || c.start < 0 {
		return
	}
	q, t, ok := c.meter.observationCPU()
	budget := compactDispatchInterval * time.Duration(c.quota) / 20000
	// A slow success can leave an already queued tick. Give the Guest
	// a quiet interval even when the Runner was waiting on I/O.
	if ok && q == c.quota && t >= c.start && !done.Before(c.at) && (t-c.start > budget || done.Sub(c.at) >= compactDispatchInterval) {
		p.completed = done
		p.quota = q
		p.previous = c.at
	}
}

func (p *publicationPace) deferOnce(c observationCost, now time.Time) bool {
	prior := *p
	p.clear()
	elapsed := now.Sub(prior.previous)
	return c.meter != nil && c.quota != 0 && c.quota == prior.quota && elapsed >= 0 && !now.Before(prior.completed) && (elapsed < 2*compactDispatchInterval || now.Sub(prior.completed) < compactDispatchInterval)
}
