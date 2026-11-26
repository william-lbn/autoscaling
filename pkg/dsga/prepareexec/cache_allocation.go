package prepareexec

import (
	"context"
	"fmt"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"reflect"
)

func (e *Executor) cacheAllocationTarget(ctx context.Context, op *journal.Operation, base budget.QualifiedTarget) (budget.QualifiedTarget, error) {
	if op == nil || op.AllocationPlan == nil {
		return base, nil
	}
	p := op.AllocationPlan
	if p.Validate() != nil || p.Transition.Base != e.source || p.Request != op.Request || !reflect.DeepEqual(base, p.Transition.Parent) {
		return base, fmt.Errorf("cache preparation changed original immutable parent")
	}
	from, err := p.Transition.From.Selector()
	if err != nil {
		return base, err
	}
	to, err := p.Transition.To.Selector()
	if err != nil {
		return base, err
	}
	actual, err := e.claims.AllocationTransition(ctx, p.Transition.Source, from, to)
	if err != nil || !reflect.DeepEqual(actual, p.Transition) {
		return base, fmt.Errorf("cache preparation original allocation Source changed")
	}
	if p.ProtocolVersion == 2 {
		if !e.resources.CacheQuotaEnabled() {
			return base, fmt.Errorf("cache preparation lacks original Root PAN3 capability")
		}
		base.Limits = p.Transition.To.Limits
	}
	return base, nil
}
