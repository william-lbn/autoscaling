//go:build !linux

package vmguard

import (
	"context"
)

func (r *Runner) advanceMigrationSource(ctx context.Context) (bool, error) { return false, nil }
func (r *Runner) publishMigrationSourceSeal(ctx context.Context, exited ProcessExit) error {
	return nil
}
