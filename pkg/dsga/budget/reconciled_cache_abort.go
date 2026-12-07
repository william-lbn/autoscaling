package budget

import "fmt"

// Command2 preserves the original retained-parent cache plan in the same Cleanup
// WAL and permanent head. Exact-PAN partial cancellation needs its own actual
// vector settlement; v3 supports only source-backed before-PG, exited-LFC0 with
// full A/N/Outside/Host retained. Other partial boundaries stay unsupported
// instead of projecting a conservative peak into exact release.
func (c ReconciledAbortCommand) validateCacheAbort() error {
	if c.ProtocolVersion == 3 {
		return c.validateCacheBeforePG()
	}
	if c.CacheBeforePG != nil {
		return fmt.Errorf("ordinary cancellation cannot contain before-PG execution context")
	}
	if c.ProtocolVersion == 1 {
		if c.AllocationPlan != nil {
			return fmt.Errorf("legacy cancellation cannot carry cache plan")
		}
		return nil
	}
	p := c.AllocationPlan
	if c.ProtocolVersion != 2 || p == nil || p.Validate() != nil || p.ProtocolVersion != 1 || p.Request != c.Capacity.Request || c.Capacity.VMBeforeMemoryBytes != p.Transition.Parent.VMMemoryBytes || c.Capacity.VMMemoryBytes != p.Transition.Parent.VMMemoryBytes {
		return fmt.Errorf("cache cancellation lacks original retained same-VM plan")
	}
	total, e := p.Transition.PeakLimits.TotalUpperBytes()
	if e != nil || total < uint64(p.Transition.PeakLimits.OutsideUpperBytes) || uint64(c.Capacity.PGAggregate.UpperBytes) != total-uint64(p.Transition.PeakLimits.OutsideUpperBytes) {
		return fmt.Errorf("cache cancellation lost full original parent aggregate")
	}
	return nil
}
func (c ReconciledAbortCommand) WithAllocationPlan(p AllocationPlan) (ReconciledAbortCommand, error) {
	if c.ProtocolVersion != 1 || c.AllocationPlan != nil {
		return ReconciledAbortCommand{}, fmt.Errorf("cache cancellation command is already frozen")
	}
	clone := p.Clone()
	c.ProtocolVersion = 2
	c.AllocationPlan = &clone
	return c, c.ValidateFor(c.Capacity.IssuerEpoch)
}
