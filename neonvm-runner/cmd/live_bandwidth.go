package main

import (
	"context"
	"errors"

	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
)

// A memory read can overlap a CPU adjustment. Never hold the writer lock
// across a Host read or QMP exchange. The epoch detects even same-target ABA.
func (s *managedCPU) liveBandwidth(ctx context.Context, id vmguard.Identity) (vmguard.LiveBandwidth, error) {
	var zero vmguard.LiveBandwidth
	start, ok := s.beginSample(ctx)
	if !ok {
		return zero, errCPUUnconfirmed
	}
	i := start.source.intent
	if !i.matchesCompact(id) {
		return zero, errCPUUnconfirmed
	}
	fact, err := start.verify(ctx)
	if err != nil || fact.Validate() != nil || fact.CommittedMillicores < uint64(i.CommittedMillicores) || !s.stillCurrent(ctx, start) {
		return zero, errors.Join(errCPUUnconfirmed, err)
	}
	return vmguard.LiveBandwidth{Identity: id, Device: i.CgroupDevice, Inode: i.CgroupInode,
		MilliCPU: i.TargetMillicores, PeriodUS: runnercpu.PeriodUS, Current: func() bool { return s.stillCurrent(ctx, start) }}, nil
}

func (i cpuIntent) matchesCompact(id vmguard.Identity) bool {
	a := i.Identity
	return i.ProtocolVersion == 1 && !i.Pending && i.Generation > 0 && a.Validate() == nil &&
		a.VMUID == id.VMUID && a.Incarnation == id.Incarnation && a.NodeUID == id.NodeUID &&
		a.RunnerPodUID == id.RunnerPodUID && a.RunnerBootID == id.RunnerBootID &&
		i.CgroupDevice != 0 && i.CgroupInode != 0 && i.MaximumVCPUs == 1 &&
		i.MinimumMillicores >= 10 && i.MinimumMillicores <= i.TargetMillicores && i.TargetMillicores <= i.MaximumMillicores &&
		i.MaximumMillicores <= 1000 && i.MaximumMillicores <= i.CommittedMillicores
}
