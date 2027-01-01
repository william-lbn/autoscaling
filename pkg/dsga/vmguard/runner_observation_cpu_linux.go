//go:build linux

package vmguard

import (
	"golang.org/x/sys/unix"
	"time"
)

func (l *linuxInitialLifecycle) observationCPU() (uint32, time.Duration, bool) {
	if l == nil || !l.mu.TryLock() {
		return 0, 0, false
	}
	var quota uint32
	if !l.stopped && l.source != nil && l.source.CompactBoot != nil {
		quota = l.source.CompactBoot.CPUMillicores
	}
	l.mu.Unlock()
	t, ok := l.runnerCPU()
	return quota, t, ok && quota != 0
}

func (*linuxInitialLifecycle) runnerCPU() (time.Duration, bool) {
	var usage unix.Rusage
	if unix.Getrusage(unix.RUSAGE_SELF, &usage) != nil {
		return 0, false
	}
	return time.Duration(usage.Utime.Nano()) + time.Duration(usage.Stime.Nano()), true
}
