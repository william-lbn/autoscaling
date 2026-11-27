//go:build linux

package resourceguard

import (
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"golang.org/x/sys/unix"
	"os"
	"path/filepath"
)

// 仅供原kernel reader使用，调用者沿现有资源flock。此适配器不取新锁、不创建
// 文件，也不发布预算/恢复许可；固定目录/lock/state的只读FD让原PAN WAL读者
// 仍使用同样的O_NOFOLLOW/所有者/inode核验。未知阶段仍由原正常消费者门阻断。
func normalSplitRuntimePlacedFromOriginalFilesLocked(config Config, p NormalSplitTopologyPolicy, current NormalSplitTopologySnapshot) error {
	if p.ProtocolVersion != 5 || current.Private == nil || current.Private.MemoryMaxBytes == p.PrivateMemoryMaxBytes {
		return splitPlaced(p, current)
	}
	if !filepath.IsAbs(config.StateDir) || filepath.Clean(config.StateDir) != config.StateDir {
		return fmt.Errorf("runtime cache state path differs")
	}
	fd, e := unix.Open(config.StateDir, unix.O_RDONLY|unix.O_DIRECTORY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		return e
	}
	dir := os.NewFile(uintptr(fd), config.StateDir)
	if e = privateRegular(fd, unix.S_IFDIR); e != nil {
		dir.Close()
		return e
	}
	var ds unix.Stat_t
	if unix.Fstat(fd, &ds) != nil || control.Uint64(ds.Dev) != current.StateDevice || control.Uint64(ds.Ino) != current.StateInode {
		dir.Close()
		return fmt.Errorf("runtime cache original state inode differs")
	}
	lockfd, e := unix.Openat(fd, "lock", unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0)
	if e != nil {
		dir.Close()
		return e
	}
	s := &lockedState{dir: dir, lock: os.NewFile(uintptr(lockfd), "original-resource-lock-readonly")}
	defer s.close()
	if e = privateRegular(lockfd, unix.S_IFREG); e != nil {
		return e
	}
	history, e := s.load()
	if e != nil || history == nil {
		return fmt.Errorf("runtime cache original resource state absent: %v", e)
	}
	return normalSplitRuntimePlacedLocked(s, history, p, current)
}
