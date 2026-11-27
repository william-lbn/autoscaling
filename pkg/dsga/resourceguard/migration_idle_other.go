//go:build !linux

package resourceguard

import (
	"context"
	"errors"
)

func (g *Guard) ObserveMigrationIdle(context.Context) (MigrationIdleReadback, error) {
	return MigrationIdleReadback{}, errors.Join(ErrUnknown, ErrMigrationIdleUnsupported)
}
