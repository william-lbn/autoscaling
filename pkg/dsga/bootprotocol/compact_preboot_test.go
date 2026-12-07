package bootprotocol

import (
	"bytes"
	"strings"
	"testing"
)

func TestCompactPhysicalReceiptUsesOriginalFixedWire(t *testing.T) {
	challenge, _ := fixedGeometryFixture()
	receipt := CompactGuestPhysicalReceipt{ProtocolVersion: 1, Scope: CompactGuestPhysicalScope, Challenge: challenge,
		GuestBootID: "12345678-1234-1234-1234-123456789abc", KernelNotesSHA256: strings.Repeat("ab", 32),
		PhysicalSHA256: strings.Repeat("cd", 32), GuestUsableBytes: 1030402048}
	var stream bytes.Buffer
	if err := WriteCompactGuestPhysicalReceipt(&stream, receipt); err != nil {
		t.Fatal(err)
	}
	wire := bytes.Clone(stream.Bytes())
	got, err := ReadCompactGuestPhysicalReceipt(&stream)
	if err != nil || got != receipt || got.MatchChallenge(challenge) != nil {
		t.Fatalf("read original fixed wire: %+v %v", got, err)
	}
	if _, err := ReadInitialPrebootReceipt(bytes.NewReader(wire)); err == nil {
		t.Fatal("legacy dynamic admission accepted physical-only compact frame")
	}
	foreign := challenge
	foreign.HostStageSHA256 = strings.Repeat("dc", 32)
	if got.MatchChallenge(foreign) == nil {
		t.Fatal("compact frame accepted another Host fence")
	}
	got.Challenge.Identity.MaximumBytes, got.Challenge.Maximum = 2<<30, 2<<30
	if WriteCompactGuestPhysicalReceipt(&stream, got) == nil {
		t.Fatal("compact receipt accepted hotplug range")
	}
}

func TestCompactPhysicalCommitBindsOriginalReceipt(t *testing.T) {
	challenge, _ := fixedGeometryFixture()
	receipt := CompactGuestPhysicalReceipt{ProtocolVersion: 1, Scope: CompactGuestPhysicalScope, Challenge: challenge,
		GuestBootID: "12345678-1234-1234-1234-123456789abc", KernelNotesSHA256: strings.Repeat("ab", 32),
		PhysicalSHA256: strings.Repeat("cd", 32), GuestUsableBytes: 1030402048}
	digest, err := receipt.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	commit := CompactHostPhysicalCommit{ProtocolVersion: 1, Scope: CompactHostPhysicalCommitScope, ReceiptSHA256: digest}
	var stream bytes.Buffer
	if err := WriteCompactHostPhysicalCommit(&stream, commit); err != nil {
		t.Fatal(err)
	}
	got, err := ReadCompactHostPhysicalCommit(&stream)
	if err != nil || got != commit || got.MatchReceipt(receipt) != nil {
		t.Fatalf("read original Compact physical commit: %+v %v", got, err)
	}
	receipt.PhysicalSHA256 = strings.Repeat("ef", 32)
	if got.MatchReceipt(receipt) == nil {
		t.Fatal("accepted another Compact physical receipt")
	}
}

func TestCompactRootBootstrapBindsPhysicalReceipt(t *testing.T) {
	challenge, _ := fixedGeometryFixture()
	receipt := CompactGuestPhysicalReceipt{ProtocolVersion: 1, Scope: CompactGuestPhysicalScope, Challenge: challenge,
		GuestBootID: "12345678-1234-1234-1234-123456789abc", KernelNotesSHA256: strings.Repeat("ab", 32),
		PhysicalSHA256: strings.Repeat("cd", 32), GuestUsableBytes: 1030402048}
	digest, err := receipt.SHA256()
	if err != nil {
		t.Fatal(err)
	}
	bootstrap := CompactGuestRootBootstrap{ProtocolVersion: 1, Scope: CompactGuestRootBootstrapScope, PhysicalReceiptSHA256: digest,
		ResourceBootstrapSHA: strings.Repeat("ef", 32), RoleCompletionSHA: strings.Repeat("ad", 32)}
	var stream bytes.Buffer
	if err := WriteCompactGuestRootBootstrap(&stream, bootstrap); err != nil {
		t.Fatal(err)
	}
	wire := bytes.Clone(stream.Bytes())
	got, err := ReadCompactGuestRootBootstrap(&stream)
	if err != nil || got != bootstrap || got.MatchPhysical(receipt) != nil {
		t.Fatalf("read original Compact Root bootstrap: %+v %v", got, err)
	}
	if _, err := ReadInitialCompletion(bytes.NewReader(wire)); err == nil {
		t.Fatal("Compact bootstrap was misread as original dynamic completion")
	}
	receipt.GuestBootID = "12345678-1234-1234-1234-123456789abd"
	if got.MatchPhysical(receipt) == nil {
		t.Fatal("Compact Root bootstrap admitted another original Guest")
	}
}
