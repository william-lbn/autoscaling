package bootprotocol

import (
	"bytes"
	"encoding/json"
	"github.com/stretchr/testify/require"
	"strings"
	"testing"
)

func hostBackingReferenceFixture(t *testing.T) HostBackingOriginHostReference {
	old := metadataWireReference(t)
	base, max := uint64(old.Prepared.Challenge.OriginalBase), uint64(old.Prepared.Challenge.Maximum)
	h := strings.Repeat("ab", 32)
	q := old.QMP
	q.Backends = bytes.ReplaceAll(q.Backends, []byte("pc.ram"), []byte("dsga-host-base"))
	out := HostBackingOriginHostReference{ProtocolVersion: 1, Scope: HostBackingOriginScope, GuestPhysicalProfileID: old.ProfileID, Prepared: old.Prepared, Movable: old.Movable, Completion: old.Completion, Process: old.Process, MaximumVCPUs: old.MaximumVCPUs, HardwareSHA256: old.HardwareSHA256, QMP: q, Backing: HostBackingOriginBacking{ProtocolVersion: 1, Kind: "hugetlb-fixed-max", HostSourceSHA256: h, PolicySHA256: h, NodeClaimSHA256: h, BirthSHA256: h, KernelFactsSHA256: h, CgroupBindingSHA256: h, Backends: []HostBackingBackend{{Role: "base", BackendID: "dsga-host-base", RegionID: "fixture-base-region", LogicalGuestBytes: base, PageSizeBytes: 2 << 20, FileSpanBytes: base, MappingBytes: base, Device: 1, Inode: 2, Seals: 7}, {Role: "virtio", BackendID: "vmem0", RegionID: "fixture-virtio-region", LogicalGuestBytes: max - base, PageSizeBytes: 2 << 20, FileSpanBytes: max - base, MappingBytes: max - base, Device: 1, Inode: 3, Seals: 7}}}}
	require.NoError(t, out.Validate())
	return out
}
func TestHostBackingOriginKeepsIndependentWireAndGuestLogicalMaximum(t *testing.T) {
	old := metadataWireReference(t)
	oldBytes, err := json.Marshal(old)
	require.NoError(t, err)
	r := hostBackingReferenceFixture(t)
	g, err := DecodeHostBackingGuestGeometry(r)
	require.NoError(t, err)
	require.Equal(t, r.Prepared.Challenge.Maximum, g.MaximumBytes)
	// 文件span独立，不能将额外Host粒度改成Guest最大值。
	r.Backing.Backends[0].FileSpanBytes += 2 << 20
	r.Backing.Backends[0].MappingBytes += 2 << 20
	g, err = DecodeHostBackingGuestGeometry(r)
	require.NoError(t, err)
	require.Equal(t, r.Prepared.Challenge.Maximum, g.MaximumBytes)
	var wire bytes.Buffer
	require.NoError(t, WriteHostBackingOriginHostReference(&wire, r))
	require.LessOrEqual(t, wire.Len(), MaxFrameBytes+frameHeaderBytes)
	back, err := ReadHostBackingOriginHostReference(&wire)
	require.NoError(t, err)
	require.Equal(t, r.QMP, back.QMP)
	require.Equal(t, r.Backing, back.Backing)
	h, err := r.SHA256()
	require.NoError(t, err)
	ack := HostBackingOriginGuestAck{1, HostBackingOriginAckScope, h, h, r.Prepared.GuestBootID, r.Movable.RootInstanceNonce}
	require.NoError(t, ack.MatchReference(r))
	require.NoError(t, WriteHostBackingOriginGuestAck(&wire, ack))
	a, err := ReadHostBackingOriginGuestAck(&wire)
	require.NoError(t, err)
	require.Equal(t, ack, a)
	commit, err := NewHostBackingOriginHostCommit(r, a)
	require.NoError(t, err)
	require.NoError(t, WriteHostBackingOriginHostCommit(&wire, commit))
	c, err := ReadHostBackingOriginHostCommit(&wire)
	require.NoError(t, err)
	require.NoError(t, c.MatchReferenceAndAck(r, a))
	after, err := json.Marshal(old)
	require.NoError(t, err)
	require.Equal(t, oldBytes, after)
	var oldWire bytes.Buffer
	require.NoError(t, WriteNormalMemoryOriginHostReference(&oldWire, old))
	_, err = ReadHostBackingOriginHostReference(&oldWire)
	require.Error(t, err)
}
func TestHostBackingOriginRejectsCrossDomainAndIncompleteBacking(t *testing.T) {
	for _, tc := range []struct {
		name   string
		mutate func(*HostBackingOriginHostReference)
	}{
		{"normal-scope", func(v *HostBackingOriginHostReference) { v.Scope = NormalMemoryOriginScope }},
		{"old-profile", func(v *HostBackingOriginHostReference) { v.GuestPhysicalProfileID = NormalMemoryOriginProfileID }},
		{"missing-source", func(v *HostBackingOriginHostReference) { v.Backing.KernelFactsSHA256 = "" }},
		{"duplicate-inode", func(v *HostBackingOriginHostReference) { v.Backing.Backends[1].Inode = v.Backing.Backends[0].Inode }},
		{"region-alias", func(v *HostBackingOriginHostReference) {
			v.Backing.Backends[1].RegionID = v.Backing.Backends[0].RegionID
		}},
		{"logical-maximum", func(v *HostBackingOriginHostReference) { v.Backing.Backends[1].LogicalGuestBytes -= 2 << 20 }},
		{"missing-map", func(v *HostBackingOriginHostReference) { v.Backing.Backends[0].MappingBytes = 0 }},
		{"missing-seal", func(v *HostBackingOriginHostReference) { v.Backing.Backends[0].Seals = 0 }},
		{"backend-cross", func(v *HostBackingOriginHostReference) { v.Backing.Backends[0].BackendID = "other-backend" }},
	} {
		t.Run(tc.name, func(t *testing.T) { v := hostBackingReferenceFixture(t); tc.mutate(&v); require.Error(t, v.Validate()) })
	}
	r := hostBackingReferenceFixture(t)
	h, err := r.SHA256()
	require.NoError(t, err)
	a := HostBackingOriginGuestAck{1, HostBackingOriginAckScope, h, h, r.Prepared.GuestBootID, r.Movable.RootInstanceNonce}
	c, err := NewHostBackingOriginHostCommit(r, a)
	require.NoError(t, err)
	c.HostStageSHA256 = strings.Repeat("cd", 32)
	require.Error(t, c.MatchReferenceAndAck(r, a))
}

func TestHostBackingOriginCompactPrefixRejectsIndependentDuplicateCopies(t *testing.T) {
	r := hostBackingReferenceFixture(t)
	body, err := json.Marshal(r)
	require.NoError(t, err)
	require.LessOrEqual(t, len(body), MaxFrameBytes)
	var fields map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(body, &fields))
	require.NotContains(t, fields, "prepared")
	var completion map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(fields["completion"], &completion))
	require.NotContains(t, completion, "challenge")
	var back HostBackingOriginHostReference
	require.NoError(t, json.Unmarshal(body, &back))
	require.Equal(t, r.Prepared, back.Prepared)
	require.Equal(t, r.Completion, back.Completion)
	fields["prepared"], err = json.Marshal(r.Prepared)
	require.NoError(t, err)
	bad, err := json.Marshal(fields)
	require.NoError(t, err)
	require.Error(t, json.Unmarshal(bad, &back), "extra independently supplied prefix must not override derived original")
	r.Prepared.GuestBootID = "12345678-abcd-1234-abcd-123456789abd"
	_, err = json.Marshal(r)
	require.Error(t, err, "Marshal must reject inconsistent in-memory prefix before omission")
}
