package main

import (
	"context"
	"errors"
	"fmt"

	vmv1 "github.com/neondatabase/autoscaling/neonvm/apis/neonvm/v1"
	"github.com/neondatabase/autoscaling/pkg/api"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
)

// cpuReadSource has no journal, window, kernel writer or Guest setter. The
// Runner binds these read handles once, before publishing its HTTP callbacks.
type cpuReadSource struct {
	intent  cpuIntent
	process func() (int, uint64, error)
	kernel  interface {
		identity() (uint64, uint64, error)
		read(string) ([]byte, error)
	}
	getGuest func(context.Context) (vmv1.MilliCPU, int, error)
}

func (s *managedCPU) sourcesLocked() cpuReadSource {
	return cpuReadSource{intent: s.intent, process: s.process, kernel: s.kernel, getGuest: s.getGuest}
}

// The reconciler and sampler need the same kernel facts and alignment rule.
// Pending here describes the measurement. Only the reconciler may persist it.
func (s cpuReadSource) read(ctx context.Context, commitment runnercpu.NodeCommitment, before *uint64) (*api.VCPUCgroup, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if s.process == nil || s.kernel == nil || s.getGuest == nil {
		return nil, fmt.Errorf("original CPU QEMU process source unavailable")
	}
	pid, start, processErr := s.process()
	if processErr != nil || pid <= 0 || start == 0 {
		return nil, errors.Join(errCPUUnconfirmed, processErr)
	}
	dev, ino, err := s.kernel.identity()
	if err != nil || dev != s.intent.CgroupDevice || ino != s.intent.CgroupInode {
		return nil, errors.Join(errCPUUnconfirmed, err, fmt.Errorf("original CPU cgroup identity differs"))
	}
	raw, err := s.kernel.read("cpu.max")
	if err != nil {
		return nil, errors.Join(errCPUUnconfirmed, err)
	}
	quota, period, err := parseCPUQuota(raw)
	if err != nil {
		return nil, errors.Join(errCPUUnconfirmed, err)
	}
	weightRaw, err := s.kernel.read("cpu.weight")
	if err != nil {
		return nil, errors.Join(errCPUUnconfirmed, err)
	}
	weight, err := parseCPUUnsigned(weightRaw)
	if err != nil {
		return nil, errors.Join(errCPUUnconfirmed, err)
	}
	*before, _ = cpuObservationBootTime()
	statRaw, err := s.kernel.read("cpu.stat")
	if err != nil {
		return nil, errors.Join(errCPUUnconfirmed, err)
	}
	pressureRaw, err := s.kernel.read("cpu.pressure")
	if err != nil {
		return nil, errors.Join(errCPUUnconfirmed, err)
	}
	usage := api.CPUUsage{StartedBootTimeNS: *before}
	statistics, err := parseCPUStatisticsWithUsage(statRaw, pressureRaw, &usage)
	if err != nil {
		return nil, errors.Join(errCPUUnconfirmed, err)
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	guest, _, err := s.getGuest(ctx)
	if err != nil || guest == 0 || guest%1000 != 0 {
		return nil, errors.Join(errCPUUnconfirmed, err, fmt.Errorf("Guest online CPU topology is not an integer fact"))
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	bootNS, clockErr := cpuObservationBootTime()
	if clockErr != nil {
		return nil, errors.Join(errCPUUnconfirmed, clockErr)
	}
	observed := &runnercpu.Observation{ObservedBootTimeNS: bootNS, NodeCommitment: commitment, ProtocolVersion: runnercpu.ProtocolVersion, Scope: runnercpu.Scope,
		Identity: s.intent.Identity, Generation: s.intent.Generation, CgroupDevice: dev, CgroupInode: ino, QEMUPID: uint32(pid), QEMUStartTicks: start,
		QuotaUS: quota, PeriodUS: period, Weight: weight, OnlineVCPUs: uint32(guest) / 1000,
		MaximumVCPUs: s.intent.MaximumVCPUs, TargetMillicores: s.intent.TargetMillicores, MaximumMillicores: s.intent.MaximumMillicores, CommittedMillicores: s.intent.CommittedMillicores,
		Pending: true, Statistics: statistics}
	current, err := observed.Millicores()
	if err != nil || current > s.intent.MaximumMillicores {
		return nil, errors.Join(errCPUUnconfirmed, err)
	}
	aligned := current == s.intent.TargetMillicores && observed.OnlineVCPUs == (current+999)/1000
	observed.Pending = !aligned
	return &api.VCPUCgroup{VCPUs: vmv1.MilliCPU(current), Managed: observed, Usage: usage}, nil
}

type cpuSampleStart struct {
	source cpuReadSource
	verify func(context.Context) (runnercpu.NodeCommitment, error)
	epoch  uint64
}

func (s *managedCPU) beginSample(ctx context.Context) (cpuSampleStart, bool) {
	if ctx.Err() != nil || !s.mu.TryLock() {
		return cpuSampleStart{}, false
	}
	defer s.mu.Unlock()
	if !s.durable || s.intent.Pending || s.intent.Generation <= 0 || s.verifyCommitment == nil {
		return cpuSampleStart{}, false
	}
	return cpuSampleStart{source: s.sourcesLocked(), verify: s.verifyCommitment, epoch: s.writeEpoch}, true
}

func (s *managedCPU) stillCurrent(ctx context.Context, start cpuSampleStart) bool {
	if !s.mu.TryLock() {
		return false
	}
	defer s.mu.Unlock()
	// A retry can leave all intent fields identical. The local epoch also
	// detects a pending -> settled transition between these two snapshots.
	return ctx.Err() == nil && s.durable && !s.intent.Pending && s.intent.Generation > 0 &&
		s.intent == start.source.intent && s.writeEpoch == start.epoch
}

// sampleUsage is optional. Never wait for the operation lock or hold it
// during Kubernetes, cgroup or Guest reads. Drop a racing read even when
// the requested quota happens to be unchanged.
func (s *managedCPU) sampleUsage(ctx context.Context) (*api.VCPUCgroup, error) {
	if !s.sampling.TryLock() {
		return nil, errCPUUnconfirmed
	}
	defer s.sampling.Unlock()
	start, ok := s.beginSample(ctx)
	var accepted *api.VCPUCgroup
	if s.observeCost != nil {
		// The observer is serialized by sampling. A failed read breaks its
		// baseline even if the next successful read has the same generation.
		defer func() { s.observeCost(ctx, start, accepted) }()
	}
	if !ok {
		return nil, errCPUUnconfirmed
	}
	commitment, err := start.verify(ctx)
	if err != nil {
		return nil, errors.Join(errCPUUnconfirmed, err)
	}
	if !s.stillCurrent(ctx, start) {
		return nil, errCPUUnconfirmed
	}
	var before uint64
	current, err := start.source.read(ctx, commitment, &before)
	if err != nil {
		return nil, err
	}
	if current.Managed.Pending || current.Managed.Validate() != nil || current.Usage.UsageUS == nil ||
		before == 0 || before > current.Managed.ObservedBootTimeNS || !s.stillCurrent(ctx, start) {
		return nil, errCPUUnconfirmed
	}
	accepted = current
	return current, nil
}
