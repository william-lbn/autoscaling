//go:build linux

package vmguard

import (
	"bytes"
	"errors"
	"sync"
)

// An immutable, process-local witness for the non-authorizing boot stage files.
// It never records eligibility, current resources, ownership or a decision.
// Only the post-ACK gate, under the existing Runner lock, may use it. The
// writer, recovery, migration and all readers of partial chains use the full
// parser. No state is shared across lifecycle objects or persisted to disk.
type initialStageWitness struct {
	mu    sync.Mutex
	files [][]byte
}

func (w *initialStageWitness) confirm(s *lockedState, n int, tail []byte) error {
	if n < 1 || n > len(initialBootStages) || len(tail) == 0 {
		return errors.New("missing original completed stage evidence")
	}
	w.mu.Lock()
	defer w.mu.Unlock()
	if w.files == nil {
		entries, err := initialBootRead(s)
		if err != nil {
			return err
		}
		if len(entries) != n {
			return errors.New("initial stage count differs from completed boot")
		}
		// The full reader already required byte equality with the canonical
		// encoding for every entry. Retain our own bytes, never caller memory.
		rows := make([][]byte, n)
		for i, entry := range entries {
			rows[i] = initialBootCanonical(entry)
			if len(rows[i]) == 0 {
				return errors.New("invalid initial stage witness")
			}
		}
		if !bytes.Equal(rows[n-1], tail) {
			return errors.New("original completion stage changed")
		}
		w.files = rows
		return nil
	}
	if n != len(w.files) || !bytes.Equal(w.files[n-1], tail) {
		return errors.New("original completed boot binding changed")
	}
	// Reopen every file on every call. Do not trust inode, mtime or size as
	// proof of unchanged contents. Also check absence of every later stage.
	if err := checkInitialStageNames(s); err != nil {
		return err
	}
	for i := range initialBootStages {
		got, err := initialBootReadFile(s, initialBootFile(i))
		if err != nil {
			return err
		}
		if i >= n {
			if got != nil {
				return errors.New("unexpected stage after completed boot")
			}
		} else if !bytes.Equal(w.files[i], got) {
			return errors.New("completed boot stage missing or altered")
		}
	}
	return nil
}
