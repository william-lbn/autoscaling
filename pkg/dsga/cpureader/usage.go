package cpureader

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/neondatabase/autoscaling/pkg/api"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// UsageSample can only be populated by a fresh, confirmed ObserveUsage.
// Keep local monotonic times and source references private to this process.
type UsageSample struct {
	failedAt                  string
	observation               runnercpu.Observation
	counterUS, startNS        uint64
	started, finished         time.Time
	birth                     budget.ObjectRef
	containerID               string
	ledgerBefore, ledgerAfter uint64
}

// UsageInterval measures the entire original Runner cgroup, including QEMU
// and I/O threads. Statistics are deltas. Current retains the final absolute
// observation for attribution. Neither grants a CPU action or releases budget.
type UsageInterval struct {
	Current                runnercpu.Observation
	UsageUS                uint64
	ElapsedMin, ElapsedMax time.Duration
	Statistics             runnercpu.Statistics
}

// ObserveUsage performs one challenge without retries. Older runners only
// support Observe. On any error discard the baseline before sampling again.
func (r *Reader) ObserveUsage(ctx context.Context, binding journal.Binding, computeInstanceID string) (*UsageSample, error) {
	sample, _, err := r.ObserveUsageWithStage(ctx, binding, computeInstanceID)
	return sample, err
}

// ObserveUsageWithStage never returns a partial sample. Only fixed stage codes
// may be recorded by the owner. HTTP bodies, resource names and errors stay local.
func (r *Reader) ObserveUsageWithStage(ctx context.Context, binding journal.Binding, computeInstanceID string) (*UsageSample, string, error) {
	sample := UsageSample{failedAt: "binding"}
	if _, err := r.observe(ctx, binding, computeInstanceID, &sample); err != nil {
		return nil, sample.failedAt, err
	}
	sample.failedAt = ""
	return &sample, "", nil
}

func (s *UsageSample) stage(name string) {
	if s != nil {
		s.failedAt = name
	}
}

func decodeCPUUsage(raw []byte) (api.VCPUCgroup, error) {
	var response api.CPUUsageResponse
	decoder := json.NewDecoder(bytes.NewReader(raw))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(&response); err != nil {
		return api.VCPUCgroup{}, err
	}
	// Only the opt-in v1 envelope uses the Runner's exact json.Marshal form.
	// Reject duplicate keys, omitted zero-valued counters, nulls, case aliases
	// and extra documents even where encoding/json would accept them.
	expected, err := json.Marshal(response)
	current := response.Current
	if err != nil || !bytes.Equal(expected, bytes.TrimSpace(raw)) || current.Managed == nil ||
		current.HistoricalGuest != nil || response.Usage.UsageUS == nil ||
		response.Usage.StartedBootTimeNS == 0 || response.Usage.StartedBootTimeNS > current.Managed.ObservedBootTimeNS {
		return api.VCPUCgroup{}, fmt.Errorf("missing or ambiguous original CPU usage readback")
	}
	current.Usage = response.Usage
	return current, nil
}

func (s *UsageSample) valid(maxAge time.Duration) bool {
	if s == nil || s.birth.Name == "" || s.birth.UID == "" || s.containerID == "" ||
		s.started.IsZero() || !s.finished.After(s.started) || s.finished.Sub(s.started) > maxAge {
		return false
	}
	o := s.observation
	return !o.Pending && o.Generation > 0 && o.Validate() == nil && o.ObservationNonce != "" &&
		s.ledgerBefore > 0 && s.ledgerBefore <= o.NodeCommitment.LedgerSequence && o.NodeCommitment.LedgerSequence <= s.ledgerAfter &&
		s.startNS > 0 && s.startNS <= o.ObservedBootTimeNS && o.ObservedBootTimeNS-s.startNS <= uint64(maxAge)
}

// Source, generation, quota, topology and commitment must all be identical.
// Other Pods may advance the node ledger. Never interpret an opaque RV as a
// sequence number. New protocol fields stay part of equality by default.
func usageSource(o runnercpu.Observation) runnercpu.Observation {
	o.ObservationNonce = ""
	o.ObservedBootTimeNS = 0
	o.Statistics = runnercpu.Statistics{}
	o.NodeCommitment.LedgerSequence = 0
	o.NodeCommitment.NodeResourceVersion = ""
	return o
}

// UsageBetween accepts consecutive successful samples. Pass time.Now() at
// consumption and explicit policy limits. A nil interval means unknown load.
// The local request brackets check freshness and clock consistency. Only the
// Runner's boot clock brackets bound the actual cpu.stat counter interval.
func UsageBetween(previous, current *UsageSample, now time.Time, minWindow, maxWindow, maxAge time.Duration) (*UsageInterval, error) {
	if minWindow <= 0 || maxWindow < minWindow || maxAge <= 0 || now.IsZero() ||
		!previous.valid(maxAge) || !current.valid(maxAge) ||
		now.Before(current.finished) || now.Sub(current.started) > maxAge {
		return nil, fmt.Errorf("original CPU usage samples missing, stale or unconfirmed")
	}
	a, b := previous.observation, current.observation
	if previous.birth != current.birth || previous.containerID != current.containerID ||
		previous.ledgerAfter > current.ledgerBefore || a.ObservationNonce == b.ObservationNonce ||
		usageSource(a) != usageSource(b) {
		return nil, fmt.Errorf("original CPU usage source changed or challenge repeated")
	}
	if current.startNS <= a.ObservedBootTimeNS || !current.started.After(previous.finished) {
		return nil, fmt.Errorf("overlapping or reversed CPU usage samples")
	}
	shortest, longest := current.startNS-a.ObservedBootTimeNS, b.ObservedBootTimeNS-previous.startNS
	localMin, localMax := current.started.Sub(previous.finished), current.finished.Sub(previous.started)
	if shortest < uint64(minWindow) || longest > uint64(maxWindow) ||
		localMax > maxWindow || localMax < time.Duration(shortest) || localMin > time.Duration(longest) {
		return nil, fmt.Errorf("unbounded or inconsistent CPU usage interval")
	}
	x, y := a.Statistics, b.Statistics
	if current.counterUS < previous.counterUS || y.Periods < x.Periods || y.ThrottledPeriods < x.ThrottledPeriods ||
		y.ThrottledUS < x.ThrottledUS || y.PressureSomeTotalUS < x.PressureSomeTotalUS {
		return nil, fmt.Errorf("original CPU usage or pressure counter regressed")
	}
	return &UsageInterval{
		Current: b, UsageUS: current.counterUS - previous.counterUS,
		ElapsedMin: time.Duration(shortest), ElapsedMax: time.Duration(longest),
		Statistics: runnercpu.Statistics{
			Periods: y.Periods - x.Periods, ThrottledPeriods: y.ThrottledPeriods - x.ThrottledPeriods,
			ThrottledUS: y.ThrottledUS - x.ThrottledUS, PressureSomeTotalUS: y.PressureSomeTotalUS - x.PressureSomeTotalUS,
		},
	}, nil
}
