package bootprotocol

import (
	"encoding/json"
	"fmt"

	control "github.com/neondatabase/autoscaling/pkg/api/dsga"
)

// FixedMemoryQMPInputs carries each original return from the same verified
// Runner QMP connection. A fixed machine has no vmem0 backend to query.
type FixedMemoryQMPInputs struct {
	Version  json.RawMessage
	Machine  json.RawMessage
	Devices  json.RawMessage
	Summary  json.RawMessage
	Backends json.RawMessage
}

// DecodeFixedMemoryGeometry is an explicit static caller contract. It does not
// certify the process identity, its Host reservation, or any Guest budget.
// The caller must identify the original PID and QMP UUID before collecting in.
func DecodeFixedMemoryGeometry(challenge InitialPrebootChallenge, in FixedMemoryQMPInputs) (NormalMemoryGeometry, error) {
	fail := func(part string) (NormalMemoryGeometry, error) {
		return NormalMemoryGeometry{}, fmt.Errorf("original fixed QEMU memory %s differs", part)
	}
	if challenge.Validate() != nil || challenge.Identity.BlockBytes != initialMemoryBlock {
		return fail("challenge")
	}
	base := challenge.OriginalBase
	if _, err := InitialMemoryArguments(InitialMemoryFixed, uint64(base),
		uint64(challenge.Identity.MinimumBytes), uint64(challenge.Identity.MaximumBytes)); err != nil {
		return fail("geometry")
	}
	for _, raw := range []json.RawMessage{in.Version, in.Machine, in.Devices, in.Summary, in.Backends} {
		if control.ValidateJSON(raw, MaxFrameBytes, 4096) != nil {
			return fail("frame")
		}
	}

	var version struct {
		QEMU *struct {
			Major *uint32 `json:"major"`
			Minor *uint32 `json:"minor"`
			Micro *uint32 `json:"micro"`
		} `json:"qemu"`
	}
	if json.Unmarshal(in.Version, &version) != nil || version.QEMU == nil ||
		version.QEMU.Major == nil || version.QEMU.Minor == nil || version.QEMU.Micro == nil ||
		*version.QEMU.Major != 8 || *version.QEMU.Minor != 1 || *version.QEMU.Micro != 5 {
		return fail("version")
	}
	var machine struct {
		Size  *uint64 `json:"size"`
		Max   uint64  `json:"max-size,omitempty"`
		Slots uint64  `json:"slots,omitempty"`
	}
	if control.UnmarshalObject(in.Machine, &machine) != nil || machine.Size == nil || *machine.Size != uint64(base) ||
		machine.Max != uint64(base) && machine.Max != 0 ||
		machine.Slots != 0 {
		return fail("machine")
	}
	var devices []json.RawMessage
	if json.Unmarshal(in.Devices, &devices) != nil || devices == nil || len(devices) != 0 {
		return fail("devices")
	}
	var summary struct {
		Base    *uint64 `json:"base-memory"`
		Plugged *uint64 `json:"plugged-memory"`
	}
	if control.UnmarshalObject(in.Summary, &summary) != nil || summary.Base == nil || *summary.Base != uint64(base) ||
		summary.Plugged == nil || *summary.Plugged != 0 {
		return fail("summary")
	}
	var backends []struct {
		ID     string    `json:"id"`
		Size   *uint64   `json:"size"`
		Nodes  *[]uint32 `json:"host-nodes"`
		Policy *string   `json:"policy"`
	}
	if json.Unmarshal(in.Backends, &backends) != nil || len(backends) != 1 {
		return fail("backend count")
	}
	b := backends[0]
	if b.ID != "pc.ram" || b.Size == nil || *b.Size != uint64(base) ||
		b.Nodes == nil || len(*b.Nodes) != 0 || b.Policy == nil || *b.Policy != "default" {
		return fail("base backend")
	}
	return NormalMemoryGeometry{Identity: challenge.Identity, BaseBytes: base, MaximumBytes: base,
		RequestedBytes: base, ActualBytes: base, QEMUVersion: [3]uint32{8, 1, 5}}, nil
}
