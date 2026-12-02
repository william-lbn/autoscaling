//go:build !linux

package vmguard

import (
	"context"
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/dsga/migrationprofile"
)

func (r *Runner) PrepareOriginalMigrationProfile(context.Context) (*migrationprofile.Snapshot, error) {
	return nil, fmt.Errorf("portable migration birth requires qualified Linux lifecycle")
}
