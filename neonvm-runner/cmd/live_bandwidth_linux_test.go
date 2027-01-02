//go:build linux

package main

import (
	"context"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/vmguard"
	"testing"
)

func bandwidthIntent() (cpuIntent, vmguard.Identity) {
	a := cpuFixtureIdentity()
	return cpuIntent{Identity: a, MinimumMillicores: 500, TargetMillicores: 1000, MaximumMillicores: 1000, MaximumVCPUs: 1, CommittedMillicores: 1000, ProtocolVersion: 1, CgroupDevice: 3, CgroupInode: 8, Generation: 3}, vmguard.Identity{VMUID: a.VMUID, RunnerPodUID: a.RunnerPodUID, RunnerBootID: a.RunnerBootID, Incarnation: a.Incarnation, NodeUID: a.NodeUID}
}
func TestLiveBandwidthFrozenBounds(t *testing.T) {
	i, id := bandwidthIntent()
	if !i.matchesCompact(id) {
		t.Fatal("within range")
	}
	for _, bad := range []uint32{0, 499, 1001} {
		i.TargetMillicores = bad
		if i.matchesCompact(id) {
			t.Fatal(bad)
		}
	}
	i.TargetMillicores = 500
	i.CommittedMillicores = 999
	if i.matchesCompact(id) {
		t.Fatal("lost reservation")
	}
	i.CommittedMillicores = 1000
	id.RunnerPodUID = "another"
	if i.matchesCompact(id) {
		t.Fatal("another Pod")
	}
}
func TestLiveBandwidthSameTargetEpoch(t *testing.T) {
	i, id := bandwidthIntent()
	s := &managedCPU{intent: i, durable: true, verifyCommitment: func(context.Context) (runnercpu.NodeCommitment, error) { return cpuNodeFactFixture(), nil }}
	v, err := s.liveBandwidth(context.Background(), id)
	if err != nil || !v.Current() || v.MilliCPU != i.TargetMillicores {
		t.Fatal(err)
	}
	s.writeEpoch++
	if v.Current() {
		t.Fatal("old witness survived journal replacement")
	}
	s.intent.Pending = true
	if _, err = s.liveBandwidth(context.Background(), id); err == nil {
		t.Fatal("pending allowed")
	}
	s.intent.Pending = false
	s.durable = false
	if _, err = s.liveBandwidth(context.Background(), id); err == nil {
		t.Fatal("uncertain persistence")
	}
}
func TestLiveBandwidthRacingCommitment(t *testing.T) {
	i, id := bandwidthIntent()
	s := &managedCPU{intent: i, durable: true}
	s.verifyCommitment = func(context.Context) (runnercpu.NodeCommitment, error) {
		s.writeEpoch++
		return cpuNodeFactFixture(), nil
	}
	if _, err := s.liveBandwidth(context.Background(), id); err == nil {
		t.Fatal("raced host verification")
	}
	s.verifyCommitment = func(context.Context) (runnercpu.NodeCommitment, error) { return runnercpu.NodeCommitment{}, nil }
	if _, err := s.liveBandwidth(context.Background(), id); err == nil {
		t.Fatal("empty host record")
	}
}
