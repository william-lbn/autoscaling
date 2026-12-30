//go:build linux

package resourceguard

import (
	"fmt"
	"os"
	"runtime"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/sys/unix"
)

// A process may retain measurements of ONE validated loader graph. No topology,
// authorization, VM, process, journal or cgroup evidence is cached. Birth and
// admission use the uncached source reader even when a layout has been sampled.
var layoutImages layoutELFCache

// Diagnostic counters only. No I/O or logging while the resource journal is held.
// Deltas cover the process, including concurrent work, never a resource grant.
var layoutReads, layoutHits, layoutMicros atomic.Int64

type layoutELFMember struct {
	object normalFilesystemObject
	info   os.FileInfo
	elf    nativeBirthELFMetadata
}

type layoutELFCache struct {
	mu    sync.Mutex
	watch *os.File
	files map[nativeBirthBuildFile]layoutELFMember
}

type layoutELFAudit struct {
	cache *layoutELFCache
	start time.Time
	next  map[nativeBirthBuildFile]layoutELFMember

	hits, reads int
}

// An unread event (including overflow, ignored or unmount) invalidates the
// entire set. Never drain a dirty queue and then treat its old hashes as fresh.
func (c *layoutELFCache) quiet() bool {
	if c.watch == nil {
		return false
	}
	p := []unix.PollFd{{Fd: int32(c.watch.Fd()), Events: unix.POLLIN}}
	n, err := unix.Poll(p, 0)
	return err == nil && n == 0 && p[0].Revents == 0
}

func (c *layoutELFCache) clear() {
	if c.watch != nil {
		_ = c.watch.Close()
	}
	c.watch = nil
	c.files = nil
}

func (c *layoutELFCache) matches(files []nativeBirthBuildFile) bool {
	if len(c.files) != len(files) {
		return false
	}
	for _, f := range files {
		if _, ok := c.files[f]; !ok {
			return false
		}
	}
	return true
}

func (c *layoutELFCache) begin(files []nativeBirthBuildFile) *layoutELFAudit {
	if c == nil || !c.mu.TryLock() {
		return nil
	}
	if !c.matches(files) || !c.quiet() {
		c.clear()
	}
	if c.watch == nil {
		fd, err := unix.InotifyInit1(unix.IN_NONBLOCK | unix.IN_CLOEXEC)
		if err != nil {
			c.mu.Unlock()
			return nil
		}
		c.watch = os.NewFile(uintptr(fd), "layout-invalidation")
	}
	return &layoutELFAudit{cache: c, start: time.Now(), next: make(map[nativeBirthBuildFile]layoutELFMember)}
}

// Watch the actual opened inode before measuring. A read-only bind mount can
// have a writable alias. A path or a timestamp alone is never a cache key.
func (c *layoutELFCache) observe(f *os.File) bool {
	const mask = unix.IN_ATTRIB | unix.IN_MODIFY | unix.IN_CLOSE_WRITE | unix.IN_MOVE_SELF | unix.IN_DELETE_SELF
	_, err := unix.InotifyAddWatch(int(c.watch.Fd()), fmt.Sprintf("/proc/self/fd/%d", f.Fd()), mask)
	runtime.KeepAlive(f)
	return err == nil
}

func layoutELFIdentity(f *os.File) (layoutELFMember, bool) {
	obj, err := normalFilesystemFDObject(int(f.Fd()))
	if err != nil || obj.Filesystem != unix.EXT4_SUPER_MAGIC || !obj.Readonly {
		return layoutELFMember{}, false
	}
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return layoutELFMember{}, false
	}
	return layoutELFMember{object: obj, info: info}, true
}

func (m layoutELFMember) same(current layoutELFMember) bool {
	return m.object == current.object && NativeBirthBuildFileUnchanged(m.info, current.info)
}

func (a *layoutELFAudit) inspect(item nativeBirthBuildFile, f *os.File) (nativeBirthELFMetadata, error) {
	var scratch nativeClosureScratch
	return a.inspectWithScratch(item, f, &scratch)
}

func (a *layoutELFAudit) inspectWithScratch(item nativeBirthBuildFile, f *os.File, scratch *nativeClosureScratch) (nativeBirthELFMetadata, error) {
	var member layoutELFMember
	var watched bool
	if a != nil && a.next != nil {
		member, watched = layoutELFIdentity(f)
		if prior, ok := a.cache.files[item]; ok && watched && prior.same(member) && a.cache.quiet() {
			a.next[item] = prior

			a.hits++
			return prior.elf, nil
		}
		if watched {
			watched = a.cache.observe(f)
		}
		if !watched {
			a.next = nil
		}
	}
	if a != nil {
		a.reads++
	}
	hash, err := scratch.fileHash(f)
	if err != nil || hash != item.SHA256 {
		return nativeBirthELFMetadata{}, fmt.Errorf("native pre-main file digest differs")
	}
	elf, err := nativeBirthParseELF(f)
	if err != nil {
		return nativeBirthELFMetadata{}, err
	}
	if watched {
		after, ok := layoutELFIdentity(f)
		if !ok || !member.same(after) {
			return nativeBirthELFMetadata{}, fmt.Errorf("native file changed during measurement")
		}
		member.elf = elf
		a.next[item] = member
	}
	return elf, nil
}

func (a *layoutELFAudit) finish(success bool) {
	c := a.cache
	// Bound watch lifetime as well as map size. On a graph change the next
	// observation starts cold, so watches for retired members never accumulate.
	if !success || a.next == nil || !c.quiet() || (c.files != nil && (a.reads != 0 || len(c.files) != len(a.next))) {
		c.clear()
	} else {
		c.files = a.next
	}
	c.mu.Unlock()
	layoutReads.Add(int64(a.reads))
	layoutHits.Add(int64(a.hits))
	layoutMicros.Add(time.Since(a.start).Microseconds())
}
