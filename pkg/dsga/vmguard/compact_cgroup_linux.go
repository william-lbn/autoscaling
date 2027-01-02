//go:build linux

package vmguard

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"
	"strconv"
	"strings"

	"golang.org/x/sys/unix"
)

type compactCPUGroupObservation struct {
	membership string
	leaf       string
	device     uint64
	inode      uint64
	quota      string
}

func (p *initialBootProcess) observeCompactCPUGroup(ctx context.Context, r *Runner, source initialBootSource, milli uint32) (compactCPUGroupObservation, error) {
	var observation compactCPUGroupObservation
	membership, err := p.compactCgroup()
	if err != nil {
		return observation, fmt.Errorf("read original compact QEMU cgroup membership: %w", err)
	}
	leaves := []string{membership}
	if membership == "/" {
		// The original Pod mounts the host hierarchy. The private namespace's
		// root is the container's leaf, not the root of that host mount.
		container, qos, err := r.OriginalCPUContainer(ctx)
		if err != nil {
			return observation, fmt.Errorf("read original compact Runner CPU container: %w", err)
		}
		if container != source.ContainerID {
			return observation, fmt.Errorf("compact Runner CPU container differs from the original launch")
		}
		leaves, err = OriginalRunnerCPUHostLeaves(source.Identity.RunnerPodUID, container, qos)
		if err != nil {
			return observation, err
		}
	}
	root, err := unix.Open("/sys/fs/cgroup", unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if err != nil {
		return observation, err
	}
	defer unix.Close(root)
	var fs unix.Statfs_t
	if err := unix.Fstatfs(root, &fs); err != nil || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return observation, fmt.Errorf("compact CPU original cgroup v2 mount unavailable")
	}
	leaf, group, identity, err := compactCPUHostLeaf(root, leaves, os.Getpid(), p.pid)
	if err != nil {
		return observation, err
	}
	defer unix.Close(group)
	quota, err := readCompactCPUHierarchy(root, group, leaf, milli)
	if err != nil {
		return observation, err
	}
	return compactCPUGroupObservation{membership: membership, leaf: leaf, device: uint64(identity.Dev), inode: identity.Ino, quota: quota}, p.alive()
}

func compactCPUHostLeaf(root int, leaves []string, runnerPID, qemuPID int) (string, int, unix.Stat_t, error) {
	var identity unix.Stat_t
	for _, leaf := range leaves {
		if value, err := compactCgroupPath("0::" + leaf); err != nil || value == "/" {
			return "", -1, identity, fmt.Errorf("original compact CPU leaf path is invalid")
		}
		group, err := unix.Openat2(root, strings.TrimPrefix(leaf, "/"), &unix.OpenHow{
			Flags:   unix.O_PATH | unix.O_DIRECTORY | unix.O_CLOEXEC,
			Resolve: unix.RESOLVE_BENEATH | unix.RESOLVE_NO_SYMLINKS | unix.RESOLVE_NO_XDEV,
		})
		if errors.Is(err, unix.ENOENT) {
			continue
		}
		if err != nil {
			return "", -1, identity, fmt.Errorf("open original compact CPU leaf: %w", err)
		}
		err = verifyCompactCPUProcessGroup(group, runnerPID, qemuPID, &identity)
		if err != nil {
			unix.Close(group)
			return "", -1, identity, err
		}
		return leaf, group, identity, nil
	}
	return "", -1, identity, fmt.Errorf("original compact CPU leaf is absent from the host hierarchy")
}

func verifyCompactCPUProcessGroup(group, runnerPID, qemuPID int, identity *unix.Stat_t) error {
	if err := unix.Fstat(group, identity); err != nil {
		return fmt.Errorf("stat original compact CPU leaf: %w", err)
	}
	read := func(name string, limit int64) ([]byte, error) {
		fd, err := unix.Openat(group, name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0)
		if err != nil {
			return nil, err
		}
		file := os.NewFile(uintptr(fd), name)
		defer file.Close()
		data, err := io.ReadAll(io.LimitReader(file, limit+1))
		if err != nil || int64(len(data)) > limit {
			return nil, fmt.Errorf("original compact CPU leaf evidence is unavailable")
		}
		return data, nil
	}
	kind, err := read("cgroup.type", 128)
	if err != nil || strings.TrimSpace(string(kind)) != "domain" {
		return fmt.Errorf("original compact CPU leaf is not a process domain")
	}
	data, err := read("cgroup.procs", 8192)
	if err != nil {
		return fmt.Errorf("read original compact CPU leaf membership: %w", err)
	}
	runner, qemu := strconv.Itoa(runnerPID), strconv.Itoa(qemuPID)
	var runnerFound, qemuFound bool
	for _, member := range strings.Fields(string(data)) {
		runnerFound = runnerFound || member == runner
		qemuFound = qemuFound || member == qemu
	}
	if runnerPID <= 0 || qemuPID <= 0 || runnerPID == qemuPID || !runnerFound || !qemuFound {
		return fmt.Errorf("original compact CPU leaf does not contain both Runner and QEMU")
	}
	return nil
}

func (g compactCPUGroupObservation) matchesBandwidth(v LiveBandwidth) bool {
	fields := strings.Fields(g.quota)
	if len(fields) != 2 || g.device != v.Device || g.inode != v.Inode || v.PeriodUS == 0 || v.MilliCPU == 0 || v.MilliCPU > 1000 {
		return false
	}
	period, e := strconv.ParseUint(fields[1], 10, 64)
	quota, err := strconv.ParseUint(fields[0], 10, 64)
	return e == nil && err == nil && period == v.PeriodUS && period <= ^uint64(0)/1000 && quota > 0 && quota <= period &&
		quota*1000 == period*uint64(v.MilliCPU)
}
