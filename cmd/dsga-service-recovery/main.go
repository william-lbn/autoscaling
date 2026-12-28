// Command dsga-service-recovery is an operator client for an existing local
// Owner. It never starts an Agent, changes leadership or discovers a new VM.
package main

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"os"
	"os/signal"
	"syscall"
	"time"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
	"github.com/neondatabase/autoscaling/pkg/dsga/localcontrol"
	"github.com/neondatabase/autoscaling/pkg/dsga/qualificationissuer"
)

var errBinding = errors.New("owner or recovery evidence changed")

// Constructed from an independently read VM and Lease, never from a
// server-selected replacement. All 64-bit wire integers are decimal strings.
type binding struct {
	VM       string         `json:"vm_uid"`
	Compute  string         `json:"compute_id"`
	Boot     control.Uint64 `json:"pg_boot_id"`
	Epoch    control.Uint64 `json:"owner_epoch"`
	Holder   string         `json:"holder_sha256"`
	Sequence control.Uint64 `json:"sequence"`
	Journal  string         `json:"journal_sha256"`
}

func digest(b []byte) string {
	h := sha256.Sum256(b)
	return hex.EncodeToString(h[:])
}

// Match the independent Lease collector's JSON string with a trailing LF.
func holderDigest(id string) string {
	raw, _ := json.Marshal(id)
	return digest(append(raw, '\n'))
}

func canonical(s string) bool {
	if len(s) != 64 {
		return false
	}
	b, err := hex.DecodeString(s)
	return err == nil && hex.EncodeToString(b) == s
}

func (b binding) target() qualificationissuer.OwnerReadTarget {
	return qualificationissuer.OwnerReadTarget{JournalSHA256: b.Journal, Owner: localcontrol.OwnerBinding{
		ProtocolVersion: 1, OwnerEpoch: b.Epoch, Instance: control.CoordinationBinding{VMUID: b.VM, ComputeInstanceID: b.Compute, PGBootID: b.Boot}}}
}

func parseBinding(in io.Reader) (binding, error) {
	var b binding
	const limit = 4096
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	if err != nil || len(raw) > limit || control.UnmarshalObjectBounded(raw, &b, limit, 32) != nil ||
		b.Boot == 0 || b.Sequence == 0 || !canonical(b.Holder) || b.target().Validate() != nil {
		return binding{}, errBinding
	}
	return b, nil
}

// The plan is a consistency check, never an authorization token. The site
// controller owns the operation lock and authorizes the exact original plan.
type intent struct {
	Target   binding                    `json:"target"`
	Action   control.CoordinationAction `json:"action"`
	Selector string                     `json:"selector"`
}

func (p intent) fingerprint() string {
	raw, _ := json.Marshal(p) // strings and canonical uint64 fields only
	return digest(raw)
}

func (b binding) matches(m *journal.Model) bool {
	if m == nil || m.PGInstance == nil || *m.PGInstance != control.Instance(b.target().Owner.Instance) ||
		m.Owner.Epoch != b.Epoch || holderDigest(m.Owner.HolderID) != b.Holder || m.Sequence != b.Sequence {
		return false
	}
	raw, err := json.Marshal(m)
	return err == nil && digest(raw) == b.Journal
}

func preflight(ctx context.Context, s *session, b binding) (*journal.Model, intent, error) {
	m, err := s.observe(ctx, b)
	if err != nil {
		return nil, intent{}, err
	}
	selector, err := recoverySelector(m)
	if err != nil || !canonical(selector) {
		return nil, intent{}, errBinding
	}
	return m, intent{Target: b, Action: control.CoordinationRecoverServiceLifecycle, Selector: selector}, nil
}

type report struct {
	Status   string         `json:"status"`
	Plan     string         `json:"plan_sha256,omitempty"`
	Journal  string         `json:"journal_sha256,omitempty"`
	Sequence control.Uint64 `json:"sequence,omitempty"`
}

func mode(args []string) (string, bool) {
	if len(args) == 1 && args[0] == "plan" {
		return "", true
	}
	if len(args) == 2 && args[0] == "apply" && canonical(args[1]) {
		return args[1], true
	}
	return "", false
}

func execute(ctx context.Context, args []string, in io.Reader) report {
	// This route is deliberately separate from plan/apply. No failure in
	// the read-back protocol can fall through to a new recovery attempt.
	if len(args) > 0 && args[0] == "inspect" {
		return inspectOriginal(ctx, args, in)
	}
	expected, ok := mode(args)
	if !ok {
		return report{Status: "invalid_mode"}
	}
	b, err := parseBinding(in)
	if err != nil {
		return report{Status: "invalid_binding"}
	}
	s, err := connect(os.Getenv("DSGA_CONTROL_SOCKET"))
	if err != nil {
		return report{Status: "unavailable"}
	}
	defer s.root.Close()
	before, p, err := preflight(ctx, s, b)
	if err != nil {
		return report{Status: "preflight_rejected"}
	}
	key := p.fingerprint()
	if expected == "" {
		return report{Status: "plan", Plan: key, Journal: b.Journal, Sequence: b.Sequence}
	}
	if expected != key {
		return report{Status: "plan_changed"}
	}
	// Never clear the claim, even on cancellation or a transport error. A
	// failed operation can have durable effects before any response arrives.
	inspect := report{Status: "inspect_original", Plan: key}
	if ctx.Err() != nil || claim(os.Getenv("DSGA_RECOVERY_EVIDENCE_DIR"), p) != nil {
		return inspect
	}
	after, err := s.submit(ctx, b, p.Selector)
	if err != nil || confirmRecovery(before, after) != nil {
		return inspect
	}
	raw, err := json.Marshal(after)
	if err != nil {
		return inspect
	}
	next := b
	next.Sequence, next.Journal = after.Sequence, digest(raw)
	current, err := s.observe(ctx, next)
	if err != nil || confirmRecovery(before, current) != nil || ctx.Err() != nil {
		return inspect
	}
	// This is the Owner's durable state. An independent SQL check is separate.
	return report{Status: "owner_serving", Plan: key, Journal: next.Journal, Sequence: next.Sequence}
}

func main() {
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()
	ctx, cancel := context.WithTimeout(ctx, 9*time.Minute)
	defer cancel()
	r := execute(ctx, os.Args[1:], os.Stdin)
	if json.NewEncoder(os.Stdout).Encode(r) != nil || r.Status != "plan" && r.Status != "owner_serving" && r.Status != "original_confirmed" {
		os.Exit(1)
	}
}
