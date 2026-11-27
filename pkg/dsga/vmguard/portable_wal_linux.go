//go:build linux

package vmguard

import (
	"bytes"
	"errors"
	"fmt"
	"golang.org/x/sys/unix"
	"io"
	"os"
)

const portableABIFile = "migration-profile-abi.json"

func portableFileLimit(name string) int {
	if name == portableBirthFile {
		return 64 * 1024
	}
	if name == portableABIFile {
		return 2 * 1024 * 1024
	}
	return 0
}
func portableRead(s *lockedState, name string) ([]byte, error) {
	bound := portableFileLimit(name)
	if s == nil || s.dir == nil || bound == 0 {
		return nil, ErrUnknown
	}
	fd, err := unix.Openat(int(s.dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if errors.Is(err, unix.ENOENT) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = privateFile(fd, unix.S_IFREG); err != nil {
		return nil, err
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(bound)+1))
	if err != nil || len(raw) == 0 || len(raw) > bound {
		return nil, ErrUnknown
	}
	return raw, nil
}
func portableFileIdentity(s *lockedState, name string, want []byte) ([3]uint64, error) {
	var none [3]uint64
	bound := portableFileLimit(name)
	if s == nil || s.dir == nil || bound == 0 || len(want) == 0 || len(want) > bound {
		return none, ErrUnknown
	}
	fd, err := unix.Openat(int(s.dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
	if err != nil {
		return none, err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = privateFile(fd, unix.S_IFREG); err != nil {
		return none, err
	}
	var a, b unix.Stat_t
	if unix.Fstat(fd, &a) != nil || a.Size != int64(len(want)) || a.Dev == 0 || a.Ino == 0 {
		return none, ErrUnknown
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	if err != nil || !bytes.Equal(raw, want) {
		return none, ErrUnknown
	}
	if unix.Fstatat(int(s.dir.Fd()), name, &b, unix.AT_SYMLINK_NOFOLLOW) != nil || a.Dev != b.Dev || a.Ino != b.Ino || a.Size != b.Size {
		return none, ErrUnknown
	}
	return [3]uint64{a.Dev, a.Ino, uint64(a.Size)}, nil
}

// 写者须持原flock；同字节恢复也要原file+dir Sync，读取不补文件/见证。
func portableWriteOnce(s *lockedState, name string, raw []byte) error {
	if s == nil || s.dir == nil || s.lock == nil || portableFileLimit(name) == 0 || len(raw) == 0 || len(raw) > portableFileLimit(name) {
		return ErrUnknown
	}
	old, err := portableRead(s, name)
	if err != nil {
		return err
	}
	if old != nil {
		if !bytes.Equal(old, raw) {
			return fmt.Errorf("portable original WAL cannot be replaced")
		}
		id, err := portableFileIdentity(s, name, raw)
		if err != nil {
			return err
		}
		fd, err := unix.Openat(int(s.dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_NONBLOCK|unix.O_CLOEXEC, 0)
		if err != nil {
			return err
		}
		f := os.NewFile(uintptr(fd), name)
		var opened unix.Stat_t
		if privateFile(fd, unix.S_IFREG) != nil || unix.Fstat(fd, &opened) != nil || [3]uint64{opened.Dev, opened.Ino, uint64(opened.Size)} != id {
			_ = f.Close()
			return ErrUnknown
		}
		err = f.Sync()
		_ = f.Close()
		if err != nil {
			return err
		}
		again, err := portableFileIdentity(s, name, raw)
		if err != nil || again != id {
			return ErrUnknown
		}
		return s.dir.Sync()
	}
	nonce, err := randomProcessNonce()
	if err != nil {
		return err
	}
	tmp := "migration-profile-" + nonce + ".tmp"
	fd, err := unix.Openat(int(s.dir.Fd()), tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_CLOEXEC|unix.O_NOFOLLOW, 0600)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), tmp)
	defer unix.Unlinkat(int(s.dir.Fd()), tmp, 0)
	if n, e := f.Write(raw); e != nil || n != len(raw) {
		_ = f.Close()
		if e != nil {
			return e
		}
		return io.ErrShortWrite
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Close(); err != nil {
		return err
	}
	if err = unix.Linkat(int(s.dir.Fd()), tmp, int(s.dir.Fd()), name, 0); err != nil {
		return err
	}
	return s.dir.Sync()
}
