package budget

import "fmt"

// 原生产者在完整来源审核后绑定原Plan；不是从当前规格猜测，也不退款父预算。
func (c FinalizationCommand) WithAllocationPlan(p AllocationPlan) (FinalizationCommand, error) {
	if c.ProtocolVersion != 1 || c.AllocationPlan != nil || p.Validate() != nil || p.Request != c.Finalized.Request {
		return FinalizationCommand{}, fmt.Errorf("cache finalization requires untouched original finalization and plan")
	}
	frozen := p.Clone()
	c.ProtocolVersion = 2
	c.AllocationPlan = &frozen
	return c, c.Validate()
}
