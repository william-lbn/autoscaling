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

const hostBackingWALMax = 128 * 1024
const hostBackingSourceFile = "host-backing-origin-host.source.json"
const hostBackingReferenceFile = "host-backing-origin-host.reference.json"
const hostBackingAckFile = "host-backing-origin-host.guest.json"
const hostBackingCommitFile = "host-backing-origin-host.commit.json"

func hostBackingWALName(n string) bool {
	return n == hostBackingLaunchFile || n == hostBackingSourceFile || n == hostBackingReferenceFile || n == hostBackingAckFile || n == hostBackingCommitFile
}
func hostBackingReadFile(s *lockedState, name string) ([]byte, error) {
	if s == nil || s.dir == nil || !hostBackingWALName(name) {
		return nil, fmt.Errorf("fixed original Host backing WAL required")
	}
	fd, err := unix.Openat(int(s.dir.Fd()), name, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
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
	raw, err := io.ReadAll(io.LimitReader(f, hostBackingWALMax+1))
	if err != nil || len(raw) == 0 || len(raw) > hostBackingWALMax {
		return nil, fmt.Errorf("original Host backing WAL unavailable or excessive")
	}
	return raw, nil
}
func hostBackingFileIdentity(s *lockedState, name string, raw []byte) ([3]uint64, error) {
	var none [3]uint64
	if s == nil || s.dir == nil || !hostBackingWALName(name) || len(raw) == 0 || len(raw) > hostBackingWALMax {
		return none, fmt.Errorf("fixed original Host backing body required")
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
	var st, path unix.Stat_t
	if unix.Fstat(fd, &st) != nil || st.Dev == 0 || st.Ino == 0 || st.Size != int64(len(raw)) {
		return none, fmt.Errorf("original Host backing inode differs")
	}
	actual, err := io.ReadAll(io.LimitReader(f, int64(len(raw))+1))
	if err != nil || !bytes.Equal(actual, raw) {
		return none, fmt.Errorf("original Host backing bytes differ: %v", err)
	}
	if unix.Fstatat(int(s.dir.Fd()), name, &path, unix.AT_SYMLINK_NOFOLLOW) != nil || path.Dev != st.Dev || path.Ino != st.Ino || path.Size != st.Size {
		return none, fmt.Errorf("original Host backing path changed across read")
	}
	return [3]uint64{st.Dev, st.Ino, uint64(st.Size)}, nil
}

// 只在原producer同flock内写固定五文件；file+dir Sync完成后才可构造私有见证。
// 读取成功不构造见证，缺失/被替换历史不补；未知预算不清空。
func hostBackingWriteOnce(s *lockedState, name string, raw []byte) error {
	if s == nil || s.dir == nil || s.lock == nil || !hostBackingWALName(name) || len(raw) == 0 || len(raw) > hostBackingWALMax {
		return fmt.Errorf("bounded original Host producer required")
	}
	old, err := hostBackingReadFile(s, name)
	if err != nil {
		return err
	}
	if old != nil {
		if !bytes.Equal(old, raw) {
			return fmt.Errorf("original Host backing WAL cannot be replaced")
		}
		id, err := hostBackingFileIdentity(s, name, raw)
		if err != nil {
			return err
		}
		if err = hostBackingSyncExisting(s, name, raw, id); err != nil {
			return err
		}
		return s.dir.Sync()
	}
	nonce, err := randomProcessNonce()
	if err != nil {
		return err
	}
	tmp := "host-backing-origin-" + nonce + ".tmp"
	fd, err := unix.Openat(int(s.dir.Fd()), tmp, unix.O_WRONLY|unix.O_CREAT|unix.O_EXCL|unix.O_NOFOLLOW|unix.O_CLOEXEC, 0600)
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
func hostBackingSyncExisting(s *lockedState, name string, want []byte, id [3]uint64) error {
	if !hostBackingWALName(name) || s == nil || s.dir == nil || s.lock == nil {
		return fmt.Errorf("original Host source lock required")
	}
	fd, err := unix.Openat(int(s.dir.Fd()), name, unix.O_RDONLY|unix.O_NOFOLLOW|unix.O_CLOEXEC|unix.O_NONBLOCK, 0)
	if err != nil {
		return err
	}
	f := os.NewFile(uintptr(fd), name)
	defer f.Close()
	if err = privateFile(fd, unix.S_IFREG); err != nil {
		return err
	}
	var a, b unix.Stat_t
	if unix.Fstat(fd, &a) != nil || [3]uint64{a.Dev, a.Ino, uint64(a.Size)} != id || a.Size != int64(len(want)) {
		return fmt.Errorf("original Host source replaced before sync")
	}
	raw, err := io.ReadAll(io.LimitReader(f, int64(len(want))+1))
	if err != nil || !bytes.Equal(raw, want) {
		return fmt.Errorf("original Host source bytes differ")
	}
	if err = f.Sync(); err != nil {
		return err
	}
	if unix.Fstatat(int(s.dir.Fd()), name, &b, unix.AT_SYMLINK_NOFOLLOW) != nil || a.Dev != b.Dev || a.Ino != b.Ino || a.Size != b.Size {
		return fmt.Errorf("original Host source path changed across sync")
	}
	return nil
}
