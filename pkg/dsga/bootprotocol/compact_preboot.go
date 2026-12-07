package bootprotocol

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

const compactGuestPhysicalFrameKind = 0x20
const compactHostPhysicalCommitFrameKind = 0x21
const compactGuestRootBootstrapFrameKind = 0x22
const CompactGuestPhysicalScope = "neon-dsga-compact-original-guest-physical-v1"
const CompactHostPhysicalCommitScope = "neon-dsga-compact-original-host-physical-commit-v1"
const CompactGuestRootBootstrapScope = "neon-dsga-compact-original-root-bootstrap-v1"

// CompactGuestPhysicalReceipt is the original fixed Guest observation
// before Root workload placement. It confers no workload or budget readiness.
type CompactGuestPhysicalReceipt struct {
	ProtocolVersion   uint32                  `json:"protocol_version"`
	Scope             string                  `json:"scope"`
	Challenge         InitialPrebootChallenge `json:"challenge"`
	GuestBootID       string                  `json:"guest_boot_id"`
	KernelNotesSHA256 string                  `json:"kernel_notes_sha256"`
	PhysicalSHA256    string                  `json:"physical_sha256"`
	GuestUsableBytes  control.Uint64          `json:"guest_usable_bytes"`
}

func (r CompactGuestPhysicalReceipt) Validate() error {
	c := r.Challenge
	if r.ProtocolVersion != 1 || r.Scope != CompactGuestPhysicalScope || c.Validate() != nil ||
		c.OriginalBase != c.BusinessMinimum || c.OriginalBase != c.Maximum || !uuid(r.GuestBootID) ||
		!digest(r.KernelNotesSHA256) || !digest(r.PhysicalSHA256) || r.GuestUsableBytes == 0 ||
		r.GuestUsableBytes > c.OriginalBase {
		return fmt.Errorf("compact original fixed Guest physical receipt differs")
	}
	return nil
}

func (r CompactGuestPhysicalReceipt) MatchChallenge(expected InitialPrebootChallenge) error {
	if r.Validate() != nil || r.Challenge != expected {
		return fmt.Errorf("compact physical Guest receipt belongs to another launch")
	}
	return nil
}

func (r *CompactGuestPhysicalReceipt) UnmarshalJSON(raw []byte) error {
	type plain CompactGuestPhysicalReceipt
	var p plain
	if err := control.UnmarshalObjectBounded(raw, &p, MaxFrameBytes, 1024); err != nil {
		return err
	}
	next := CompactGuestPhysicalReceipt(p)
	if err := next.Validate(); err != nil {
		return err
	}
	*r = next
	return nil
}

func WriteCompactGuestPhysicalReceipt(w io.Writer, r CompactGuestPhysicalReceipt) error {
	if err := r.Validate(); err != nil {
		return err
	}
	return writeFrame(w, compactGuestPhysicalFrameKind, r)
}

func ReadCompactGuestPhysicalReceipt(r io.Reader) (CompactGuestPhysicalReceipt, error) {
	var out CompactGuestPhysicalReceipt
	err := readFrame(r, compactGuestPhysicalFrameKind, &out)
	return out, err
}

func (r CompactGuestPhysicalReceipt) SHA256() (string, error) {
	if err := r.Validate(); err != nil {
		return "", err
	}
	raw, err := json.Marshal(r)
	if err != nil {
		return "", err
	}
	sum := sha256.Sum256(raw)
	return hex.EncodeToString(sum[:]), nil
}

// CompactHostPhysicalCommit confirms durable Host receipt of the original
// Guest physical facts. Root role admission is a separate transaction.
type CompactHostPhysicalCommit struct {
	ProtocolVersion uint32 `json:"protocol_version"`
	Scope           string `json:"scope"`
	ReceiptSHA256   string `json:"receipt_sha256"`
}

func (c CompactHostPhysicalCommit) Validate() error {
	if c.ProtocolVersion != 1 || c.Scope != CompactHostPhysicalCommitScope || !digest(c.ReceiptSHA256) {
		return fmt.Errorf("invalid original Compact Host physical commit")
	}
	return nil
}

func (c CompactHostPhysicalCommit) MatchReceipt(r CompactGuestPhysicalReceipt) error {
	sum, err := r.SHA256()
	if err != nil || c.Validate() != nil || c.ReceiptSHA256 != sum {
		return fmt.Errorf("Compact Host physical commit belongs to another original Guest receipt")
	}
	return nil
}

func (c *CompactHostPhysicalCommit) UnmarshalJSON(raw []byte) error {
	type plain CompactHostPhysicalCommit
	var p plain
	if err := control.UnmarshalObjectBounded(raw, &p, MaxFrameBytes, 16); err != nil {
		return err
	}
	next := CompactHostPhysicalCommit(p)
	if err := next.Validate(); err != nil {
		return err
	}
	*c = next
	return nil
}

func WriteCompactHostPhysicalCommit(w io.Writer, c CompactHostPhysicalCommit) error {
	if err := c.Validate(); err != nil {
		return err
	}
	return writeFrame(w, compactHostPhysicalCommitFrameKind, c)
}

func ReadCompactHostPhysicalCommit(r io.Reader) (CompactHostPhysicalCommit, error) {
	var out CompactHostPhysicalCommit
	err := readFrame(r, compactHostPhysicalCommitFrameKind, &out)
	return out, err
}

// CompactGuestRootBootstrap reports durable Root role and resource
// initialization while the original PG workload is still closed.
type CompactGuestRootBootstrap struct {
	ProtocolVersion       uint32 `json:"protocol_version"`
	Scope                 string `json:"scope"`
	PhysicalReceiptSHA256 string `json:"physical_receipt_sha256"`
	ResourceBootstrapSHA  string `json:"resource_bootstrap_sha256"`
	RoleCompletionSHA     string `json:"role_completion_sha256"`
}

func (r CompactGuestRootBootstrap) Validate() error {
	if r.ProtocolVersion != 1 || r.Scope != CompactGuestRootBootstrapScope ||
		!digest(r.PhysicalReceiptSHA256) || !digest(r.ResourceBootstrapSHA) || !digest(r.RoleCompletionSHA) {
		return fmt.Errorf("invalid original compact Root bootstrap")
	}
	return nil
}

func (r CompactGuestRootBootstrap) MatchPhysical(receipt CompactGuestPhysicalReceipt) error {
	sha, err := receipt.SHA256()
	if err != nil || r.Validate() != nil || r.PhysicalReceiptSHA256 != sha {
		return fmt.Errorf("compact Root bootstrap belongs to another original physical receipt")
	}
	return nil
}

func (r *CompactGuestRootBootstrap) UnmarshalJSON(raw []byte) error {
	type plain CompactGuestRootBootstrap
	var v plain
	if err := control.UnmarshalObjectBounded(raw, &v, MaxFrameBytes, 32); err != nil {
		return err
	}
	next := CompactGuestRootBootstrap(v)
	if err := next.Validate(); err != nil {
		return err
	}
	*r = next
	return nil
}

func WriteCompactGuestRootBootstrap(w io.Writer, r CompactGuestRootBootstrap) error {
	if err := r.Validate(); err != nil {
		return err
	}
	return writeFrame(w, compactGuestRootBootstrapFrameKind, r)
}

func ReadCompactGuestRootBootstrap(r io.Reader) (CompactGuestRootBootstrap, error) {
	var out CompactGuestRootBootstrap
	err := readFrame(r, compactGuestRootBootstrapFrameKind, &out)
	return out, err
}
