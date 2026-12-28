package main

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"io"
	"os"
	"syscall"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
	"github.com/neondatabase/autoscaling/pkg/dsga/journal"
)

// 只查原意图。受信调用方须提供写前归档和独立采集的当前绑定。
// 不能以同一地址、同一名称或某次成功打开的回执代替同一代实例。
type inspection struct {
	prior   intent
	current binding
	before  *journal.Model
}

func parseInspection(in io.Reader, plan string) (inspection, error) {
	// Keep the journal's full byte and nesting limits. The read-only
	// envelope carries the original bytes without decoding nested keys.
	const limit = (journal.MaxRawBytes+2)/3*4 + 2*4096 + 256
	raw, err := io.ReadAll(io.LimitReader(in, limit+1))
	var req map[string]json.RawMessage
	if err != nil || len(raw) > limit || !canonical(plan) ||
		control.ValidateObservationJSON(raw, limit, 128) != nil ||
		json.Unmarshal(raw, &req) != nil || len(req) != 3 {
		return inspection{}, errBinding
	}
	original, err := parseBinding(bytes.NewReader(req["original"]))
	if err != nil {
		return inspection{}, errBinding
	}
	current, err := parseBinding(bytes.NewReader(req["current"]))
	if err != nil || current.Sequence <= original.Sequence || current.Journal == original.Journal {
		return inspection{}, errBinding
	}
	identity := current
	identity.Journal, identity.Sequence = original.Journal, original.Sequence
	if identity != original {
		return inspection{}, errBinding
	}
	var encoded string
	if json.Unmarshal(req["before_base64"], &encoded) != nil || len(encoded) > base64.StdEncoding.EncodedLen(journal.MaxRawBytes) {
		return inspection{}, errBinding
	}
	body, err := base64.StdEncoding.Strict().DecodeString(encoded)
	var before journal.Model
	if err != nil || len(body) > journal.MaxRawBytes || base64.StdEncoding.EncodeToString(body) != encoded ||
		json.Unmarshal(body, &before) != nil ||
		before.Validate() != nil || !original.matches(&before) {
		return inspection{}, errBinding
	}
	selector, err := recoverySelector(&before)
	prior := intent{Target: original, Action: control.CoordinationRecoverServiceLifecycle, Selector: selector}
	if err != nil || !canonical(selector) || prior.fingerprint() != plan {
		return inspection{}, errBinding
	}
	return inspection{prior: prior, current: current, before: &before}, nil
}

// A claim is necessary, never sufficient. It can exist before the Owner
// received anything. Incomplete files are retained and are never repaired here.
func existingClaim(dir string, p intent) bool {
	if !canonical(p.Selector) || checkEvidenceDirectory(dir) != nil {
		return false
	}
	root, err := os.OpenRoot(dir)
	if err != nil {
		return false
	}
	defer root.Close()
	name := "recovery-" + p.Selector + ".intent"
	first, err := root.Lstat(name)
	if err != nil || !validClaimFile(first) {
		return false
	}
	f, err := root.OpenFile(name, os.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0)
	if err != nil {
		return false
	}
	defer f.Close()
	opened, err := f.Stat()
	if err != nil || !validClaimFile(opened) || !os.SameFile(opened, first) {
		return false
	}
	buf, err := io.ReadAll(io.LimitReader(f, 66))
	if err != nil || string(buf) != p.fingerprint()+"\n" {
		return false
	}
	last, err := root.Lstat(name)
	return err == nil && validClaimFile(last) && os.SameFile(opened, last) &&
		last.ModTime().Equal(opened.ModTime())
}

func validClaimFile(i os.FileInfo) bool {
	st, ok := i.Sys().(*syscall.Stat_t)
	return ok && i.Mode() == 0600 && i.Size() == 65 && st.Nlink == 1 && st.Uid == uint32(os.Geteuid())
}

// No writes, including on malformed inputs, timeouts, and partially closed
// lifecycles. Keep the original operation open until independently reconciled.
func inspectOriginal(ctx context.Context, args []string, in io.Reader) report {
	if len(args) != 2 || args[0] != "inspect" || !canonical(args[1]) {
		return report{Status: "invalid_mode"}
	}
	pending := report{Status: "inspect_original", Plan: args[1]}
	check, err := parseInspection(in, args[1])
	dir := os.Getenv("DSGA_RECOVERY_EVIDENCE_DIR")
	if err != nil || ctx.Err() != nil || !existingClaim(dir, check.prior) {
		return pending
	}
	s, err := connect(os.Getenv("DSGA_CONTROL_SOCKET"))
	if err != nil {
		return pending
	}
	defer s.root.Close()
	current, err := s.observe(ctx, check.current)
	if err != nil || !check.current.matches(current) || confirmRecovery(check.before, current) != nil ||
		!existingClaim(dir, check.prior) || !s.unchanged() || ctx.Err() != nil {
		return pending
	}
	// Only the original Owner transition is confirmed. SQL is independent.
	return report{Status: "original_confirmed", Plan: args[1], Journal: check.current.Journal, Sequence: check.current.Sequence}
}
