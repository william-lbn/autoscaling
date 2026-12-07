//go:build !linux

package vmguard

import (
	"encoding/json"
	"fmt"

	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
	"github.com/neondatabase/autoscaling/pkg/dsga/budget"
	"github.com/neondatabase/autoscaling/pkg/dsga/hostguard"
)

func (InitialBootstrapPublication) InspectCompactOriginal(Birth, budget.ObjectRef) (
	bootprotocol.FixedMemoryQMPInputs, json.RawMessage, string, CompactBootstrapPublication, error) {
	return bootprotocol.FixedMemoryQMPInputs{}, nil, "", CompactBootstrapPublication{}, fmt.Errorf("original Compact Runner proof requires Linux")
}

func (InitialBootstrapPublication) MatchCompactHost(Birth, budget.ObjectRef, hostguard.Model) error {
	return fmt.Errorf("original Compact Host proof requires Linux")
}
