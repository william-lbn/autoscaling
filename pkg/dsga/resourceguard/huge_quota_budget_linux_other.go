//go:build linux && !amd64

package resourceguard

import (
	"context"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// 只有经过审核的 amd64 内核提供完整物理来源。
func (g *Guard) hugeTransitionBudgetLocked(context.Context, *lockedState, *record, NormalSplitTopologySnapshot, control.Uint64, control.Uint64, NormalQuotaEnvelope, *hugeQuotaProgress) (normalQuotaBudget, error) {
	return normalQuotaBudget{}, ErrUnknown
}
