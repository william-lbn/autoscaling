package qualificationissuer

import (
	"encoding/json"
	"errors"
	"fmt"
	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

var ErrGuestHugeHostSourceRequired = errors.New("original independent Host physical backing source required")

func (q *QualifiedIntent) UnmarshalJSON(raw []byte) error {
	type plain QualifiedIntent
	var p plain
	if err := control.UnmarshalObjectBounded(raw, &p, MaxReportBytes, 256); err != nil {
		return err
	}
	var fields map[string]json.RawMessage
	if err := json.Unmarshal(raw, &fields); err != nil {
		return err
	}
	if _, present := fields["huge_pools"]; present && len(p.HugePools) == 0 {
		return fmt.Errorf("explicit complete Guest hstate targets required")
	}
	*q = QualifiedIntent(p)
	return nil
}

func (q QualifiedIntent) validateHugeIntent(version uint32) error {
	if version != 3 {
		if q.HugePools != nil {
			return fmt.Errorf("explicit HugeTLB intent requires collector v3")
		}
		return nil
	}
	// Reuse Limits' ordering, cardinality, overflow and whole-pool checks.
	shape := resourceguard.Limits{MemoryMaxBytes: q.NormalMemoryMaxBytes, OutsideUpperBytes: 1, HugePools: q.HugePools}
	if err := shape.Validate(); err != nil {
		return fmt.Errorf("complete independent normal and HugeTLB intent required: %w", err)
	}
	return nil
}
