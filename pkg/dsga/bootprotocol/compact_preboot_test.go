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
