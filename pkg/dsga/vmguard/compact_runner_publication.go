package vmguard

import (
	"encoding/json"
	"fmt"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/bootprotocol"
)

const compactRunnerPublicationScope = "neon-dsga-compact-original-fixed-runner-v1"

// CompactBootstrapPublication binds the durable Root acknowledgement to
// the original fixed Host geometry. It contains no Resize result.
type CompactBootstrapPublication struct {
	Physical bootprotocol.CompactGuestPhysicalReceipt `json:"physical"`
	Root     bootprotocol.CompactGuestRootBootstrap   `json:"root"`
}

func (p InitialBootstrapPublication) MarshalJSON() ([]byte, error) {
	type plain InitialBootstrapPublication
	if p.Compact == nil {
		return json.Marshal(plain(p))
	}
	return json.Marshal(struct {
		ProtocolVersion    uint32                       `json:"protocol_version"`
		Scope              string                       `json:"scope"`
		CompletedEntryJSON []byte                       `json:"completed_entry_json"`
		Compact            *CompactBootstrapPublication `json:"compact"`
	}{p.ProtocolVersion, p.Scope, p.CompletedEntryJSON, p.Compact})
}

func (p *InitialBootstrapPublication) UnmarshalJSON(raw []byte) error {
	var wire struct {
		ProtocolVersion    uint32          `json:"protocol_version"`
		Scope              string          `json:"scope"`
		CompletedEntryJSON []byte          `json:"completed_entry_json"`
		Completion         json.RawMessage `json:"completion,omitempty"`
		Compact            json.RawMessage `json:"compact,omitempty"`
	}
	if err := control.UnmarshalObjectBounded(raw, &wire, 32*1024, 4096); err != nil {
		return err
	}
	next := InitialBootstrapPublication{ProtocolVersion: wire.ProtocolVersion, Scope: wire.Scope, CompletedEntryJSON: wire.CompletedEntryJSON}
	if wire.ProtocolVersion == 3 {
		if len(wire.Completion) != 0 || len(wire.Compact) == 0 {
			return fmt.Errorf("compact Runner proof cannot carry dynamic completion")
		}
		var compact CompactBootstrapPublication
		if err := control.UnmarshalObject(wire.Compact, &compact); err != nil {
			return err
		}
		next.Compact = &compact
	} else {
		if len(wire.Compact) != 0 || len(wire.Completion) == 0 {
			return fmt.Errorf("legacy Runner proof cannot carry compact completion")
		}
		if err := json.Unmarshal(wire.Completion, &next.Completion); err != nil {
			return err
		}
	}
	*p = next
	return nil
}
