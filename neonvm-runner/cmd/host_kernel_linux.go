//go:build linux

package main

import (
	"context"
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/api/runnercpu"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"os"
)

// 复用原CPUGroup固定FD和原唯一Start/Wait的pidfd；不另猜HostPath或扫描树。
func (s *managedCPU) observeHostKernel(ctx context.Context) (*hostbacking.KernelFacts, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	group, ok := s.kernel.(*originalCPUGroup)
	if !ok || group == nil || group.qemu == nil {
		return nil, fmt.Errorf("original Runner/QEMU cgroup required")
	}
	if err := s.authorize(ctx, runnercpu.Command{}, 0); err != nil {
		return nil, err
	}
	facts, err := hostbacking.ObserveKernel(ctx, func(check func(int, uint64, uint64, uint32, uint64) error) error {
		dev, ino, err := group.fixedIdentity()
		if err != nil {
			return err
		}
		err = group.qemu(func(pid int, start uint64) error {
			if err := cpuGroupContains(group.fd, os.Getpid()); err != nil {
				return err
			}
			if err := cpuGroupContains(group.fd, pid); err != nil {
				return err
			}
			return check(group.fd, dev, ino, uint32(pid), start)
		})
		if err != nil {
			return err
		}
		lastDev, lastIno, err := group.fixedIdentity()
		if err != nil || lastDev != dev || lastIno != ino {
			return fmt.Errorf("original Host cgroup changed after read")
		}
		return nil
	})
	return facts, err
}
