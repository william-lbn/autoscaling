//go:build linux

package resourceguard

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

func TestLaunchSeparateImagesRequireContent(t *testing.T) {
	d := t.TempDir()
	open := func(name, content string) *os.File {
		path := filepath.Join(d, name)
		if err := os.WriteFile(path, []byte(content), 0500); err != nil {
			t.Fatal(err)
		}
		f, err := os.Open(path)
		if err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = f.Close() })
		return f
	}
	a := open("original", "aabb")
	b := open("other", "aabb")
	c := open("replacement", "aaab")
	if matchLaunchImage(a, b) != nil || matchLaunchImage(a, c) == nil {
		t.Fatal("separate descriptor proof")
	}
	if err := b.Close(); err != nil {
		t.Fatal(err)
	}
	if matchLaunchImage(a, b) == nil {
		t.Fatal("closed descriptor accepted")
	}
}

func TestLaunchQualificationWaitsForGeneration(t *testing.T) {
	var guard Guard
	if guard.compactArraysBusyLocked() {
		t.Fatal("unrelated reader acquired an array dependency")
	}
	original := &arrayRegistryOriginal{}
	arrayGuardBindings.Store(&guard, &arrayGuardBinding{original: original})
	defer arrayGuardBindings.Delete(&guard)
	if !guard.compactArraysBusyLocked() {
		t.Fatal("missing registration")
	}
	current := &arrayRegistryGeneration{}
	original.current = current
	for i := range current.startup {
		if !guard.compactArraysBusyLocked() {
			t.Fatal("partial population", i)
		}
		current.startup[i] = true
	}
	if guard.compactArraysBusyLocked() {
		t.Fatal("original generation still blocks fresh proof")
	}
	current.retiring = true
	if !guard.compactArraysBusyLocked() {
		t.Fatal("retiring generation")
	}
	original.current = &arrayRegistryGeneration{}
	if !guard.compactArraysBusyLocked() {
		t.Fatal("previous completion carried into new generation")
	}
	current.retiring = false
	original.current = current
	original.failed = true
	if !guard.compactArraysBusyLocked() {
		t.Fatal("failed generation")
	}
}

func TestLaunchLockTimingSeparatesAdmission(t *testing.T) {
	timing := newNativeRPCTiming(context.Background(), "array")
	timing.recordLock(nil)
	timing.recordLock(&journalTurn{})
	if timing.queueMS != -1 || timing.flockMS != -1 {
		t.Fatal("missing timing presented as no contention")
	}
	start := time.Now()
	turn := journalTurn{start: start, head: start.Add(9 * time.Millisecond), locked: start.Add(23 * time.Millisecond)}
	timing.recordLock(&turn)
	if timing.queueMS != 9 || timing.flockMS != 14 || timing.acquiredMS != -1 {
		t.Fatal("mixed admission, flock, or handler entry")
	}
}

func TestLaunchInterruptedProofHasNoOutput(t *testing.T) {
	guard := &Guard{}
	guard.config.ExecutionModel = TrustedControllerExecutionModel
	guard.compactBegins.enter()
	defer guard.compactBegins.leave()
	proof, err := guard.InspectCompactGuestQualification(context.Background())
	if !errors.Is(err, errCompactBeginPending) || proof.ProtocolVersion != 0 || proof.RootStateSHA256 != "" {
		t.Fatal("busy startup returned optional evidence")
	}
}

func TestLaunchImageIdentityConstraints(t *testing.T) {
	o := normalFilesystemObject{Device: 1, Inode: 2, MountID: 3, Filesystem: unix.EXT4_SUPER_MAGIC, Readonly: true}
	st := syscall.Stat_t{Dev: 1, Ino: 2, Mode: unix.S_IFREG | 0555, Nlink: 1, Size: 128}
	if !launchObjectEligible(o, &st) {
		t.Fatal("immutable regular executable")
	}
	for _, bad := range []normalFilesystemObject{{}, {Device: 1, Inode: 2, MountID: 3, Filesystem: unix.EXT4_SUPER_MAGIC},
		{Device: 1, Inode: 2, MountID: 3, Filesystem: unix.TMPFS_MAGIC, Readonly: true}} {
		if launchObjectEligible(bad, &st) {
			t.Fatal("untrusted filesystem")
		}
	}
	for _, mutate := range []func(*syscall.Stat_t){
		func(s *syscall.Stat_t) { s.Mode |= 0020 }, func(s *syscall.Stat_t) { s.Mode = unix.S_IFDIR | 0555 },
		func(s *syscall.Stat_t) { s.Uid = 1 }, func(s *syscall.Stat_t) { s.Ino++ }, func(s *syscall.Stat_t) { s.Nlink = 0 },
		func(s *syscall.Stat_t) { s.Dev++ }, func(s *syscall.Stat_t) { s.Size = 0 }, func(s *syscall.Stat_t) { s.Size = 256<<20 + 1 },
	} {
		bad := st
		mutate(&bad)
		if launchObjectEligible(o, &bad) {
			t.Fatal("unsafe descriptor")
		}
	}
}

func TestLaunchQualificationGateReleases(t *testing.T) {
	var g Guard
	ctx := context.Background()
	if err := g.qualificationCheckpoint(ctx); err != nil {
		t.Fatal(err)
	}
	g.compactBegins.enter()
	g.compactBegins.enter()
	g.compactBegins.leave()
	if !errors.Is(g.qualificationCheckpoint(ctx), errCompactBeginPending) {
		t.Fatal("qualification overlaps pending launch")
	}
	g.compactBegins.leave()
	if err := g.qualificationCheckpoint(ctx); err != nil {
		t.Fatal(err)
	}
}

func TestLaunchCanceledReaderCannotPublish(t *testing.T) {
	var g Guard
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	g.compactBegins.enter()
	defer g.compactBegins.leave()
	if !errors.Is(g.qualificationCheckpoint(ctx), context.Canceled) {
		t.Fatal("lost cancellation")
	}
}

func TestLaunchQualificationRequiresEligibleView(t *testing.T) {
	original := View{Birth: &ProcessIdentity{}, BootstrapApplied: true, SystemPlacementObserved: true}
	if !compactProofCandidate(&original) || compactProofCandidate(nil) {
		t.Fatal("qualification candidate")
	}
	for _, mutate := range []func(*View){
		func(v *View) { v.Birth = nil }, func(v *View) { v.Held = &Command{} }, func(v *View) { v.Original = &Command{} },
		func(v *View) { v.SystemPlacementObserved = false }, func(v *View) { v.BootstrapApplied = false },
	} {
		v := original
		mutate(&v)
		if compactProofCandidate(&v) {
			t.Fatal("cannot bind optional evidence")
		}
	}
}
