//go:build linux

package resourceguard

import (
	"encoding/binary"
	"fmt"
	"github.com/stretchr/testify/require"
	"testing"
)

func TestArrayRegistryWireHugeV2OriginalGeometry(t *testing.T) {
	q := arrayRegistryWireFixture()
	q.ProtocolVersion = 2
	for i := range q.Ranges {
		q.Ranges[i].Page = 2 << 20
		q.Ranges[i].Mapped = (q.Ranges[i].Maximum + (2 << 20) - 1) &^ uint64((2<<20)-1)
	}
	raw, err := encodeArrayRegistryWire(q)
	require.NoError(t, err)
	require.Equal(t, "NDSGARR2", string(raw[:8]))
	decoded, err := decodeArrayRegistryWire(raw)
	require.NoError(t, err)
	require.Equal(t, q, decoded)
	old := q
	old.ProtocolVersion = 0
	_, err = encodeArrayRegistryWire(old)
	require.Error(t, err)
	for _, mode := range []string{"mixed-granule", "huge4k", "unknown-version", "header-borrow"} {
		t.Run(mode, func(t *testing.T) {
			x := q
			switch mode {
			case "mixed-granule":
				x.Ranges[1].Page = 4 << 20
			case "huge4k":
				x.Ranges[1].Page = 4096
			case "unknown-version":
				x.ProtocolVersion = 3
			case "header-borrow":
				b := append([]byte(nil), raw...)
				b[7] = '1'
				binary.BigEndian.PutUint32(b[8:12], 1)
				_, err := decodeArrayRegistryWire(b)
				require.Error(t, err)
				return
			}
			_, err := encodeArrayRegistryWire(x)
			require.Error(t, err)
		})
	}
	reply := arrayRegistryWireReply{ProtocolVersion: 2, RequestSHA: arrayRegistryRequestSHA(raw), RegistrationNonce: [32]byte{1}, ResourceFloor: 1, MappingGeneration: 1}
	b, err := reply.encode()
	require.NoError(t, err)
	require.Equal(t, "NDSGARA2", string(b[:8]))
}
func TestArrayRegistryActualHugeSmaps(t *testing.T) {
	r := arrayRegistryWireRange{Base: 0x400000, Mapped: 2 << 20, Page: 2 << 20}
	body := fmt.Sprintf("400000-600000 rw-s 00000000 00:01 42\nKernelPageSize: 2048 kB\nVmFlags: rd wr sh ht nr\n")
	require.NoError(t, arrayRegistryHugeSmapsText(body, r))
	for _, b := range []string{"400000-600000 rw-s 00000000 00:01 42\nKernelPageSize: 4 kB\nVmFlags: ht nr\n", "400000-600000 rw-s 00000000 00:01 42\nKernelPageSize: 2048 kB\nVmFlags: ht\n", body + body, body + "VmFlags: ht nr\n"} {
		require.Error(t, arrayRegistryHugeSmapsText(b, r))
	}
}
func TestNativeFilterAuditHugeV2Granules(t *testing.T) {
	r, old := nativeAuditFixture(t)
	r.Original.ProtocolVersion = 2
	r.Original.ArrayProvider = "hugetlb"
	r.Original.ArrayPageBytes = [4]uint64{2 << 20, 2 << 20, 2 << 20, 2 << 20}
	lengths, total, err := r.Original.geometry()
	require.NoError(t, err)
	r.TotalReservedBytes = total
	b := make([]byte, 176)
	copy(b, old[:144])
	copy(b, "NDSGFP02")
	binary.BigEndian.PutUint32(b[8:12], 2)
	binary.BigEndian.PutUint64(b[40:48], total)
	for i := range r.Ranges {
		r.Ranges[i] = nativeBirthRange{Base: uint64(i+1) * (4 << 20), ReservedBytes: lengths[i], ElementBytes: r.Original.ElementBytes[i]}
		o := 48 + i*24
		binary.BigEndian.PutUint64(b[o:o+8], r.Ranges[i].Base)
		binary.BigEndian.PutUint64(b[o+8:o+16], lengths[i])
		binary.BigEndian.PutUint64(b[144+8*i:152+8*i], 2<<20)
	}
	b = append(b, old[144:]...)
	got, err := decodeNativeFilterAudit(b, r)
	require.NoError(t, err)
	require.Equal(t, r, got.Request)
	wrong := append([]byte(nil), b...)
	binary.BigEndian.PutUint64(wrong[144:152], 4<<20)
	_, err = decodeNativeFilterAudit(wrong, r)
	require.Error(t, err)
	_, err = decodeNativeFilterAudit(old, r)
	require.Error(t, err)
}
