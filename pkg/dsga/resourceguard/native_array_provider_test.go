package resourceguard

import (
	"bytes"
	"encoding/binary"
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

func hugeArrayPolicyFixture() NativeArrayProviderPolicy {
	return NativeArrayProviderPolicy{1, "hugetlb", [4]uint32{2 << 20, 2 << 20, 2 << 20, 2 << 20}, "normal", 1000}
}

func TestNativeArrayProviderOriginalGroupSettings(t *testing.T) {
	p := hugeArrayPolicyFixture()
	s, err := p.Settings(1000)
	require.NoError(t, err)
	require.Equal(t, "NEON_DSGA_DYNAMIC_ARRAY_PROVIDER=hugetlb:2048", s.EnvironmentEntry)
	require.Equal(t, "2048kB", s.PostgresConfig["dynamic_shared_buffers_huge_page_size"])
	require.Equal(t, "off", s.PostgresConfig["huge_pages"])
	_, err = p.Settings(1001)
	require.Error(t, err)
	p.PageBytes[1] = 4096
	require.Error(t, p.Validate())
}

func TestNativeArrayProviderNormalJSONUnchangedAndNoAliasing(t *testing.T) {
	source, _, _, _ := nativeBirthSourceFixture(t)
	raw, err := json.Marshal(source.binding.Policy)
	require.NoError(t, err)
	require.False(t, bytes.Contains(raw, []byte("array_provider")))
	e, _ := nativeBirthWireFixture()
	b, err := json.Marshal(e)
	require.NoError(t, err)
	require.False(t, bytes.Contains(b, []byte("array_page_bytes")))
	p := hugeArrayPolicyFixture()
	copy := p
	copy.PageBytes[0] = 4096
	require.Equal(t, uint32(2<<20), p.PageBytes[0])
}

func TestNativeArrayProviderBudgetCoversAllArrays(t *testing.T) {
	source, _, _, _ := nativeBirthSourceFixture(t)
	p := hugeArrayPolicyFixture()
	need, err := p.requiredBytes(256, source.binding.Policy.ElementBytes)
	require.NoError(t, err)
	require.Equal(t, uint64(8<<20), need)
	require.NoError(t, p.validateBudget(256, source.binding.Policy.ElementBytes, source.resource.Limits))
	limited := source.resource.Limits
	limited.HugePools = append([]HugePool(nil), limited.HugePools...)
	limited.HugePools[0].Pages = 3
	require.Error(t, p.validateBudget(256, source.binding.Policy.ElementBytes, limited))
}

func TestNativeArrayProviderV2WireBindsOriginalGranules(t *testing.T) {
	e, _ := nativeBirthWireFixture()
	e.ProtocolVersion = 2
	e.ArrayProvider = "hugetlb"
	e.ArrayPageBytes = [4]uint64{2 << 20, 2 << 20, 2 << 20, 2 << 20}
	lengths, total, err := e.geometry()
	require.NoError(t, err)
	r := nativeBirthRequest{Original: e, TotalReservedBytes: total}
	base := uint64(1 << 30)
	for i := range r.Ranges {
		r.Ranges[i] = nativeBirthRange{base, lengths[i], e.ElementBytes[i]}
		base += lengths[i]
	}
	raw, err := encodeNativeBirthRequestValue(r)
	require.NoError(t, err)
	require.Len(t, raw, 264)
	require.Equal(t, "NDSGBR02", string(raw[:8]))
	decoded, err := decodeNativeBirthRequest(raw, e)
	require.NoError(t, err)
	require.Equal(t, r, decoded)
	wrong := append([]byte(nil), raw...)
	binary.BigEndian.PutUint64(wrong[232:240], 4096)
	_, err = decodeNativeBirthRequest(wrong, e)
	require.Error(t, err)
	_, err = decodeNativeBirthRequest(raw[:232], e)
	require.Error(t, err)
	old, oldRaw := nativeBirthWireFixture()
	_, err = decodeNativeBirthRequest(raw, old)
	require.Error(t, err)
	_, err = decodeNativeBirthRequest(oldRaw, e)
	require.Error(t, err)
	ack, err := encodeNativeBirthACK(e)
	require.NoError(t, err)
	require.NoError(t, nativeBirthHeader(ack[:], 2, e))
}
