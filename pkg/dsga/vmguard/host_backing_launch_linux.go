//go:build linux

package vmguard

import (
	"context"
	"errors"
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostbacking"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
)

// 此私有槽只保存同原unstarted cmd、真实Backing对象及同CPU组的真实FD。
// 无JSON恢复器，既不接任意Host路径，也不以该对象代替真实Start/Wait事实。
type hostBackingLaunch struct {
	owner                   *linuxInitialLifecycle
	command                 *exec.Cmd
	backing                 *hostbacking.Backing
	attachment              hostbacking.Attachment
	budget                  HostBackingBirthBudget
	group                   *os.File
	groupDevice, groupInode uint64
	launch                  *hostBackingLaunchRecord
	launchFile              [3]uint64
	launchSHA               string
}

func (r *Runner) BindOriginalHostBacking(ctx context.Context, cmd *exec.Cmd, b *hostbacking.Backing, a hostbacking.Attachment, group *os.File) error {
	if r == nil || b == nil || group == nil {
		return fmt.Errorf("original live backing and cgroup FD required")
	}
	l, ok := r.initial.(*linuxInitialLifecycle)
	if !ok || l == nil || l.r != r {
		return fmt.Errorf("original initial lifecycle required")
	}
	before, err := r.InspectHostBackingBirth(ctx)
	if err != nil {
		return err
	}
	if err = b.VerifyAttachment(cmd, a); err != nil {
		return err
	}
	if before.Geometry != a.Geometry {
		return fmt.Errorf("original backing differs from birth maximum envelope")
	}
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(int(group.Fd()), &st) != nil || unix.Fstatfs(int(group.Fd()), &fs) != nil || st.Mode&unix.S_IFMT != unix.S_IFDIR || fs.Type != unix.CGROUP2_SUPER_MAGIC || st.Dev == 0 || st.Ino == 0 {
		return fmt.Errorf("original cgroup v2 FD required")
	}
	value := &hostBackingLaunch{owner: l, command: cmd, backing: b, attachment: a, budget: before, group: group, groupDevice: uint64(st.Dev), groupInode: st.Ino}
	if err = value.checkGroup(os.Getpid()); err != nil {
		return err
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.hostBacking != nil || l.source != nil || l.process != nil || l.stopped {
		return fmt.Errorf("original Host backing launch cannot be rebound")
	}
	l.hostBacking = value
	return nil
}
func (h *hostBackingLaunch) checkGroup(pids ...int) error {
	if h == nil || h.group == nil || h.groupDevice == 0 || h.groupInode == 0 {
		return ErrUnknown
	}
	fd := int(h.group.Fd())
	var st unix.Stat_t
	var fs unix.Statfs_t
	if unix.Fstat(fd, &st) != nil || unix.Fstatfs(fd, &fs) != nil || uint64(st.Dev) != h.groupDevice || st.Ino != h.groupInode || fs.Type != unix.CGROUP2_SUPER_MAGIC {
		return ErrUnknown
	}
	read := func(name string) ([]byte, error) {
		n, err := unix.Openat(fd, name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
		if err != nil {
			return nil, err
		}
		f := os.NewFile(uintptr(n), name)
		defer f.Close()
		raw, err := io.ReadAll(io.LimitReader(f, 32769))
		if err != nil || len(raw) == 0 || len(raw) > 32768 {
			return nil, ErrUnknown
		}
		return raw, nil
	}
	kind, err := read("cgroup.type")
	if err != nil || strings.TrimSpace(string(kind)) != "domain" {
		return fmt.Errorf("complete original Host process domain required")
	}
	raw, err := read("cgroup.procs")
	if err != nil {
		return err
	}
	members := map[int]bool{}
	for _, v := range strings.Fields(string(raw)) {
		pid, e := strconv.Atoi(v)
		if e != nil || pid <= 0 || strconv.Itoa(pid) != v || members[pid] {
			return ErrUnknown
		}
		members[pid] = true
	}
	for _, pid := range pids {
		if !members[pid] {
			return fmt.Errorf("original Runner/QEMU not in fixed Host cgroup")
		}
	}
	return nil
}
func (l *linuxInitialLifecycle) verifyHostBackingLaunch(ctx context.Context, cmd *exec.Cmd) error {
	l.mu.Lock()
	h := l.hostBacking
	l.mu.Unlock()
	if h == nil {
		return nil
	}
	if h.owner != l || h.command != cmd {
		return fmt.Errorf("original Host backing command object changed")
	}
	if err := h.backing.VerifyAttachment(cmd, h.attachment); err != nil {
		return err
	}
	if err := h.checkGroup(os.Getpid()); err != nil {
		return err
	}
	now, err := l.r.InspectHostBackingBirth(ctx)
	if err != nil {
		return err
	}
	before := h.budget
	if now.Identity != before.Identity || now.VMGeneration != before.VMGeneration || now.FrozenVMSpecSHA256 != before.FrozenVMSpecSHA256 || now.Owner != before.Owner || now.LeaseUID != before.LeaseUID || now.HostBinding != before.HostBinding || now.HostOrigin != before.HostOrigin || now.PlacementSHA256 != before.PlacementSHA256 || now.HostLedgerSequence < before.HostLedgerSequence || now.Geometry != before.Geometry || now.RunnerNormalMemoryBytes != before.RunnerNormalMemoryBytes {
		return fmt.Errorf("original Host maximum hold changed before Start")
	}
	return nil
}

// 仅原Start捕获的p及同一lifecycle可调用；原processGuard+flock由调用者持有。
// 返回的是同原QEMU实际FD/VMA和全hstate事实，Qualified仍false，不构造许可。
func (h *hostBackingLaunch) observe(ctx context.Context, l *linuxInitialLifecycle, p *initialBootProcess) (*hostbacking.Observation, *hostbacking.KernelFacts, error) {
	if h == nil || h.owner != l || p == nil || h.command == nil || h.command.Process == nil || h.command.Process.Pid != p.pid {
		return nil, nil, ErrUnknown
	}
	original := func(check func(int, uint64) error) error {
		if err := p.alive(); err != nil {
			return err
		}
		if err := h.checkGroup(os.Getpid(), p.pid); err != nil {
			return err
		}
		err := check(p.pid, p.start)
		return errors.Join(err, p.alive(), h.checkGroup(os.Getpid(), p.pid))
	}
	facts, err := h.backing.Observe(original, h.attachment.BaseFD-3)
	if err != nil {
		return nil, nil, err
	}
	kernel, err := hostbacking.ObserveKernel(ctx, func(check func(int, uint64, uint64, uint32, uint64) error) error {
		return original(func(pid int, start uint64) error {
			return check(int(h.group.Fd()), h.groupDevice, h.groupInode, uint32(pid), start)
		})
	})
	if err != nil {
		return nil, nil, err
	}
	return facts, kernel, nil
}
