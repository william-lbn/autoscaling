//go:build linux

package resourceguard

import (
	"fmt"
	"os"
	"syscall"

	"golang.org/x/sys/unix"
)

// The two peers compare their *open* ELF descriptors, never caller paths.
// Two descriptors pinning the same immutable image object identify the same
// bytes. For separately installed copies, keep the original content proof.
// This does not authenticate an image against a manifest or replace the
// launcher's pidfd, task, privilege, static-ELF or source checks.
func sameLaunchObject(a, b layoutELFMember) bool {
	if a.info == nil || b.info == nil || !a.same(b) {
		return false
	}
	st, ok := a.info.Sys().(*syscall.Stat_t)
	return ok && launchObjectEligible(a.object, st)
}

func launchObjectEligible(o normalFilesystemObject, st *syscall.Stat_t) bool {
	return st != nil && o.Readonly && o.Filesystem == unix.EXT4_SUPER_MAGIC && o.MountID != 0 &&
		o.Inode != 0 && st.Dev == o.Device && st.Ino == o.Inode && st.Uid == 0 &&
		st.Nlink > 0 && st.Mode&unix.S_IFMT == unix.S_IFREG && st.Mode&0022 == 0 && st.Mode&0111 != 0 &&
		st.Size > 0 && st.Size <= 256<<20
}

func matchLaunchImage(a, b *os.File) error {
	first, ok := layoutELFIdentity(a)
	if ok {
		second, valid := layoutELFIdentity(b)
		if valid && sameLaunchObject(first, second) {
			return nil
		}
	}
	left, err := nativeBirthFileHash(a)
	if err != nil {
		return err
	}
	right, err := nativeBirthFileHash(b)
	if err != nil {
		return err
	}
	if left != right {
		return fmt.Errorf("launcher image mismatch")
	}
	return nil
}
