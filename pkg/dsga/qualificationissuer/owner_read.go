package qualificationissuer

import (
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"net/url"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/localcontrol"
	"github.com/neondatabase/autoscaling/pkg/dsga/owner"
	"github.com/neondatabase/autoscaling/pkg/dsga/resourceguard"
)

// OwnerReadTarget pins an already identified running PG and the SHA256 from
// the independently read VM journal envelope. Discovery never replaces them.
type OwnerReadTarget struct {
	Owner         localcontrol.OwnerBinding
	JournalSHA256 string
}

func (t OwnerReadTarget) Validate() error {
	if len(t.JournalSHA256) != 64 {
		return readFailure("target", "invalid")
	}
	b, err := hex.DecodeString(t.JournalSHA256)
	if t.Owner.ProtocolVersion != 1 || t.Owner.OwnerEpoch == 0 || control.Instance(t.Owner.Instance).Validate() != nil ||
		err != nil || hex.EncodeToString(b) != t.JournalSHA256 {
		return readFailure("target", "invalid")
	}
	return nil
}

// OwnerSnapshot reports observations only. It omits commands, receipts,
// process IDs and credentials. A missing initial comparison means there was
// no retained initial budget. A false comparison is never a release permit.
type OwnerSnapshot struct {
	Owner                  localcontrol.OwnerBinding `json:"owner"`
	Sequence               control.Uint64            `json:"sequence"`
	JournalSHA256          string                    `json:"journal_sha256"`
	ServiceClosurePresent  bool                      `json:"service_closure_present"`
	ResourceSHA256         string                    `json:"resource_sha256"`
	BootstrapApplied       bool                      `json:"bootstrap_applied"`
	OriginalPresent        bool                      `json:"original_present"`
	HeldPresent            bool                      `json:"held_present"`
	InitialAggregateMatch  *bool                     `json:"initial_aggregate_match,omitempty"`
	MemoryMaxBytes         control.Uint64            `json:"memory_max_bytes"`
	MemoryCurrentBytes     control.Uint64            `json:"memory_current_bytes"`
	GuestMemTotalBytes     control.Uint64            `json:"guest_mem_total_bytes"`
	SwapMaxBytes           control.Uint64            `json:"swap_max_bytes"`
	SwapCurrentBytes       control.Uint64            `json:"swap_current_bytes"`
	CgroupPopulated        bool                      `json:"cgroup_populated"`
	HugePools              []resourceguard.HugePool  `json:"huge_pools"`
	WholePoolUpperBytes    control.Uint64            `json:"whole_pool_upper_bytes"`
	HugeSurplusPages       control.Uint64            `json:"huge_surplus_pages"`
	HugeOvercommitDisabled bool                      `json:"huge_overcommit_disabled"`
}

// ReadOwnerSnapshot uses the existing private Agent socket. Each read carries
// the same expected binding. No caller-supplied action or recovery is possible.
func (r *LocalRoot) ReadOwnerSnapshot(ctx context.Context, t OwnerReadTarget) (OwnerSnapshot, error) {
	var empty OwnerSnapshot
	if err := t.Validate(); err != nil {
		return empty, err
	}
	expected := t.Owner
	var found localcontrol.OwnerBinding
	if err := r.call(ctx, http.MethodGet, localcontrol.OwnerPath+"?vm_uid="+url.QueryEscape(expected.Instance.VMUID), nil, &found); err != nil {
		return empty, err
	}
	if found != expected {
		return empty, readFailure("discovery", "owner_mismatch")
	}
	var snapshot OwnerSnapshot
	for i, action := range [...]control.CoordinationAction{control.CoordinationState, control.CoordinationResourceState, control.CoordinationState} {
		stage := [...]string{"state", "resource", "repeat"}[i]
		cmd := control.CoordinationCommand{ProtocolVersion: 1, Instance: expected.Instance, ExpectedOwnerEpoch: expected.OwnerEpoch, Action: action}
		body, err := json.Marshal(cmd)
		if err != nil || cmd.Validate() != nil {
			return empty, readFailure(stage, "command")
		}
		var result owner.CoordinationResult
		if err = r.call(ctx, http.MethodPost, localcontrol.CommandPath, body, &result); err != nil {
			var failure *rootReadFailure
			if errors.As(err, &failure) {
				return empty, readFailure(stage, failure.reason)
			}
			return empty, readFailure(stage, "request")
		}
		if result.ProtocolVersion != 1 || result.Instance != expected.Instance || result.OwnerEpoch != expected.OwnerEpoch {
			return empty, readFailure(stage, "owner_mismatch")
		}
		// executeResourceControl also returns its own post-observation State.
		m := result.State
		if m == nil || m.PGInstance == nil || *m.PGInstance != control.Instance(expected.Instance) ||
			m.Owner.Epoch != expected.OwnerEpoch || m.ResourceIdentity == nil {
			return empty, readFailure(stage, "journal_binding")
		}
		raw, err := json.Marshal(m)
		if err != nil || SHA256(raw) != t.JournalSHA256 {
			return empty, readFailure(stage, "journal_changed")
		}
		v := result.ResourceState
		if action == control.CoordinationState {
			if v != nil {
				return empty, readFailure(stage, "unexpected_resource")
			}
			continue
		}
		// The SDK's JSON codecs validate the complete journal and resource view.
		if v == nil || v.Identity != *m.ResourceIdentity || v.IssuerFloorEpoch != expected.OwnerEpoch {
			return empty, readFailure(stage, "binding")
		}
		raw, err = json.Marshal(v)
		if err != nil {
			return empty, readFailure(stage, "encoding")
		}
		a := v.Actual
		snapshot = OwnerSnapshot{
			Owner: expected, Sequence: m.Sequence, JournalSHA256: t.JournalSHA256, ServiceClosurePresent: m.ServiceClosure != nil,
			ResourceSHA256: SHA256(raw), BootstrapApplied: v.BootstrapApplied, OriginalPresent: v.Original != nil, HeldPresent: v.Held != nil,
			MemoryMaxBytes: a.MemoryMaxBytes, MemoryCurrentBytes: a.MemoryCurrentBytes, GuestMemTotalBytes: a.GuestMemTotalBytes,
			SwapMaxBytes: a.SwapMaxBytes, SwapCurrentBytes: a.SwapCurrentBytes, CgroupPopulated: a.CgroupPopulated,
			HugePools: a.HugePools, WholePoolUpperBytes: a.WholePoolUpperBytes, HugeSurplusPages: a.HugeSurplusPages,
			HugeOvercommitDisabled: a.HugeOvercommitDisabled,
		}
		if m.InitialHeld != nil {
			initial, err := m.InitialBudgetFor()
			if err != nil {
				return empty, readFailure(stage, "initial_budget")
			}
			matched := initial.PGAggregate.Match(*v) == nil
			snapshot.InitialAggregateMatch = &matched
		}
	}
	if current, err := originalAgentSocket(r.path); err != nil || current != r.socket {
		return empty, readFailure("repeat", "socket_identity")
	}
	if ctx.Err() != nil {
		return empty, readFailure("repeat", "context_ended")
	}
	return snapshot, nil
}
