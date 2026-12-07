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
const CompactGuestPhysicalScope = "neon-dsga-compact-original-guest-physical-v1"
const CompactHostPhysicalCommitScope = "neon-dsga-compact-original-host-physical-commit-v1"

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
