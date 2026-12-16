//go:build linux || darwin

package resourceguard

import (
	"context"
	"errors"
	"fmt"
	"os"
	"runtime"
	"strings"
	"sync"
	"time"

	"golang.org/x/sync/semaphore"
	"golang.org/x/sys/unix"
	"k8s.io/klog/v2"
)

// Each open file still has to acquire the original exclusive flock. Only
// the head of the local queue competes for it, so a stream of new RPCs
// cannot repeatedly overtake a sleeping waiter on the same inode.
type journalLockID struct{ device, inode uint64 }
type journalLine struct {
	admission *semaphore.Weighted
	refs      int
}

var journalLines = struct {
	sync.Mutex
	lines map[journalLockID]*journalLine
}{lines: make(map[journalLockID]*journalLine)}

func referenceLine(id journalLockID) (*journalLine, int) {
	journalLines.Lock()
	defer journalLines.Unlock()
	line := journalLines.lines[id]
	if line == nil {
		line = &journalLine{admission: semaphore.NewWeighted(1)}
		journalLines.lines[id] = line
	}
	line.refs++
	return line, line.refs - 1
}

type journalTurn struct {
	readID                               uint64
	role                                 string
	attempts, contentions, interruptions uint64
	id                                   journalLockID
	line                                 *journalLine
	once                                 sync.Once
	start, head, locked                  time.Time
	ahead                                int
	outcome                              string
	callers                              [9]uintptr
	count                                int
}

// Resolve only code symbols for slow acquisitions, never arguments,
// state paths, journal data or caller-provided operation labels.
func (t *journalTurn) source() string {
	it := runtime.CallersFrames(t.callers[:t.count])
	for {
		f, more := it.Next()
		if _, name, found := strings.Cut(f.Function, "/resourceguard."); found {
			switch name {
			case "lockState", "(*Guard).withRecord", "(*Guard).withRecordObserved":
			default:
				return name
			}
		}
		if !more {
			return "other"
		}
	}
}

// Called only after closing the lock descriptor, including on errors.
// Wake the next local waiter before logging. Other processes contend
// through the file lock, including any inherited duplicate descriptor.
func (t *journalTurn) finish() {
	if t == nil {
		return
	}
	t.once.Do(func() {
		end := time.Now()
		head, locked := t.head, t.locked
		if !head.IsZero() {
			t.line.admission.Release(1)
		} else {
			head = end
		}
		journalLines.Lock()
		t.line.refs--
		if t.line.refs == 0 {
			delete(journalLines.lines, t.id)
		}
		journalLines.Unlock()
		if end.Sub(t.start) < time.Second {
			return
		}
		if locked.IsZero() {
			locked = end
		}
		klog.InfoS("DSGA journal lock timing",
			"guard_pid", os.Getpid(), "read_id", t.readID, "service_role", t.role,
			"lock_device", t.id.device, "lock_inode", t.id.inode,
			"flock_calls", t.attempts, "flock_busy", t.contentions, "flock_intr", t.interruptions, "source", t.source(), "result", t.outcome,
			"local_ahead", t.ahead, "queue_ms", head.Sub(t.start).Milliseconds(),
			"flock_ms", locked.Sub(head).Milliseconds(), "hold_ms", end.Sub(locked).Milliseconds())
	})
}

func (s *lockedState) acquire(ctx context.Context, path string) (*lockedState, error) {
	if ctx == nil {
		s.close()
		return nil, fmt.Errorf("missing resource lock context")
	}
	started := time.Now()
	cost, _ := ctx.Value(rootReadCostKey{}).(*rootReadCost)
	if cost != nil {
		defer cost.addLock(started)
	}
	fd := int(s.lock.Fd())
	var st unix.Stat_t
	if err := unix.Fstat(fd, &st); err != nil {
		s.close()
		return nil, err
	}
	t := &journalTurn{start: started, id: journalLockID{uint64(st.Dev), uint64(st.Ino)}}
	if cost != nil {
		t.readID = cost.readID
	}
	t.role, _ = ctx.Value(journalRoleKey{}).(string)
	t.count = runtime.Callers(2, t.callers[:])
	t.line, t.ahead = referenceLine(t.id)
	s.turn = t
	fail := func(err error) (*lockedState, error) {
		t.outcome = "error"
		if errors.Is(err, context.Canceled) {
			t.outcome = "canceled"
		}
		if errors.Is(err, context.DeadlineExceeded) {
			t.outcome = "deadline"
		}
		s.close()
		return nil, err
	}
	if err := t.line.admission.Acquire(ctx, 1); err != nil {
		return fail(err)
	}
	t.head = time.Now()
	for {
		if err := ctx.Err(); err != nil {
			return fail(err)
		}
		t.attempts++
		err := unix.Flock(fd, unix.LOCK_EX|unix.LOCK_NB)
		if err == nil {
			t.locked = time.Now()
			if err := ctx.Err(); err != nil {
				return fail(err)
			}
			// An open descriptor pins an inode but does not prevent renaming
			// the directory or lock file while this request is queued.
			if err := s.sameJournal(path, t.id); err != nil {
				return fail(err)
			}
			if err := ctx.Err(); err != nil {
				return fail(err)
			}
			t.outcome = "acquired"
			return s, nil
		}
		// Count contention separately from interruptions. The existing retry
		// cadence, lock identity checks and cancellation fence stay unchanged.
		if errors.Is(err, unix.EWOULDBLOCK) {
			t.contentions++
		} else if errors.Is(err, unix.EINTR) {
			t.interruptions++
		} else {
			return fail(err)
		}
		select {
		case <-ctx.Done():
			return fail(ctx.Err())
		case <-time.After(10 * time.Millisecond):
		}
	}
}

func (s *lockedState) sameJournal(path string, id journalLockID) error {
	dir := int(s.dir.Fd())
	var original, current, lock unix.Stat_t
	if err := unix.Fstat(dir, &original); err != nil {
		return err
	}
	if err := unix.Lstat(path, &current); err != nil {
		return err
	}
	if err := unix.Fstatat(dir, "lock", &lock, unix.AT_SYMLINK_NOFOLLOW); err != nil {
		return err
	}
	if current.Dev != original.Dev || current.Ino != original.Ino || uint64(lock.Dev) != id.device || uint64(lock.Ino) != id.inode {
		return fmt.Errorf("resource journal replaced while waiting")
	}
	if err := privateRegular(dir, unix.S_IFDIR); err != nil {
		return err
	}
	return privateRegular(int(s.lock.Fd()), unix.S_IFREG)
}
