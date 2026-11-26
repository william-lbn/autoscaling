package budgetexec

import (
	"context"
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"reflect"
)

// 最终落账前由原claims Reader重读同immutable UID/完整原文及Base，不能因LFC
// 已完成就省略当前来源/原完整峰值的寿命。现切片仍保持全部父预算，不授精确降N。
func (e *Executor) cacheFinalizationPlan(ctx context.Context, op *journal.Operation, p budget.Prepared) (*budget.AllocationPlan, error) {
	if op == nil || op.AllocationPlan == nil || e.claims == nil {
		return nil, fmt.Errorf("cache finalization original plan or reader absent")
	}
	plan := op.AllocationPlan
	if plan.Validate() != nil || plan.Resource != e.id || plan.Request != op.Request || p.MatchAllocationPlan(*plan) != nil {
		return nil, fmt.Errorf("cache finalization changed original prepared full parent")
	}
	from, err := plan.Transition.From.Selector()
	if err != nil {
		return nil, err
	}
	to, err := plan.Transition.To.Selector()
	if err != nil {
		return nil, err
	}
	actual, err := e.claims.AllocationTransition(ctx, plan.Transition.Source, from, to)
	if err != nil || !reflect.DeepEqual(actual, plan.Transition) {
		return nil, fmt.Errorf("cache finalization original allocation source changed: %v", err)
	}
	base, err := e.claims.Qualification(ctx, plan.Transition.Base)
	if err != nil || base.Identity != e.id {
		return nil, fmt.Errorf("cache finalization original Base identity changed: %v", err)
	}
	if plan.ProtocolVersion == 2 {
		if _, e := op.SettledCacheNormalEnvelope(); e != nil {
			return nil, e
		}
	}
	frozen := plan.Clone()
	return &frozen, nil
}
