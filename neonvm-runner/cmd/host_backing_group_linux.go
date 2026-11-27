//go:build linux

package main

import (
	"fmt"
	"golang.org/x/sys/unix"
	"os"
)

// 原CPU组在初始化后安装了QEMU观察者，但这里明确尚未Start，因此只复制
// 该对象并去掉副本的QEMU读者来核原Runner；不改原对象、不产生CPU就绪事实。
func (s *managedCPU) originalHostBackingGroup() (*os.File, error) {
	if s == nil {
		return nil, fmt.Errorf("original managed CPU group missing")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	g, ok := s.kernel.(*originalCPUGroup)
	if !ok || g == nil {
		return nil, fmt.Errorf("original kernel cgroup required")
	}
	before := *g
	before.qemu = nil
	dev, ino, err := before.fixedIdentity()
	if err != nil {
		return nil, err
	}
	if dev != s.intent.CgroupDevice || ino != s.intent.CgroupInode || !s.durable {
		return nil, fmt.Errorf("original CPU journal and Host cgroup differ")
	}
	fd, err := unix.FcntlInt(uintptr(g.fd), unix.F_DUPFD_CLOEXEC, 3)
	if err != nil {
		return nil, err
	}
	return os.NewFile(uintptr(fd), "original-runner-host-cgroup"), nil
}
