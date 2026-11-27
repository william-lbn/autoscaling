//go:build linux

package vmguard

import (
	"context"
	"errors"
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/dsga/migrationprofile"
)

// PrepareOriginalMigrationProfile只供原Runner启动路径调用，没有HTTP入口。
// 从原Store/CM取得定义；空选择保留历史，未知或已启动时不得换新定义。
func (r *Runner) PrepareOriginalMigrationProfile(ctx context.Context) (*migrationprofile.Snapshot, error) {
	if r == nil || r.store == nil || r.core == nil {
		return nil, ErrUnknown
	}
	l, ok := r.initial.(*linuxInitialLifecycle)
	if !ok || l == nil {
		return nil, fmt.Errorf("portable profile requires original explicit low-base Linux lifecycle")
	}
	l.mu.Lock()
	busy := l.profileSelected || l.source != nil || l.process != nil || l.stopped
	l.mu.Unlock()
	if busy {
		return nil, fmt.Errorf("portable birth selection is already fixed")
	}
	reader, err := migrationprofile.New(r.core)
	if err != nil {
		return nil, err
	}
	snapshot, err := reader.Observe(ctx, r.store)
	if errors.Is(err, migrationprofile.ErrNotSelected) {
		snapshot = nil
	} else if err != nil {
		return nil, err
	}
	if snapshot != nil && (r.birth.InitialMode == nil || snapshot.Definition().GuestKernelSHA256 != r.birth.InitialMode.KernelBuildSHA256) {
		return nil, fmt.Errorf("portable profile differs from original Guest kernel")
	}
	l.mu.Lock()
	defer l.mu.Unlock()
	if l.profileSelected || l.source != nil || l.process != nil || l.stopped {
		return nil, ErrUnknown
	}
	l.profileSelected = true
	l.profile = snapshot
	return snapshot, nil
}
