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
	var usage unix.Rusage
	if quota == 0 || unix.Getrusage(unix.RUSAGE_SELF, &usage) != nil {
		return 0, 0, false
	}
	return quota, time.Duration(usage.Utime.Nano()) + time.Duration(usage.Stime.Nano()), true
}
