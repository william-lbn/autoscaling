//go:build !linux

package vmguard

import (
	"context"
	"fmt"
)

func (r *Runner) ObserveMigrationExecution(context.Context, string) (*MigrationExecutionReadback, error) {
	return nil, fmt.Errorf("original native migration execution observation requires Linux")
}
