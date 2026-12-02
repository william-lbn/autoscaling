package migrationprofile

import (
	"github.com/stretchr/testify/require"
	"testing"
)

func TestNamedCPUExpansionPreservesExactValuesAndCanonicalPropertyOrder(t *testing.T) {
	first := []byte(`{"model":{"name":"base","props":{"sse":true,"family":6,"xlevel":18446744073709551615,"model-id":"QEMU Virtual CPU"}}}`)
	second := []byte(`{"model":{"props":{"xlevel":18446744073709551615,"model-id":"QEMU Virtual CPU","family":6,"sse":true},"name":"base"}}`)
	one, err := ExpandedCPUModelSHA256("qemu64", first)
	require.NoError(t, err)
	two, err := ExpandedCPUModelSHA256("qemu64", second)
	require.NoError(t, err)
	require.Equal(t, one, two)
	other, err := ExpandedCPUModelSHA256("qemu64-v1", first)
	require.NoError(t, err)
	require.NotEqual(t, one, other)
	for _, body := range []string{`{"model":{"name":"base","props":{"sse":true,"sse":false}}}`, `{"model":{"name":"base","props":{"x":9007199254740993.0}}}`, `{"model":{"name":"base","props":{"x":1e3}}}`, `{"model":{"name":"base","props":{"x":null}}}`, `{"model":{"name":"base","props":{"x":[]}}}`, `{"model":{"name":"base","props":{"x":{}}}}`, `{"model":{"name":"base","props":{"x":-0}}}`, `{"model":{"name":"base","props":{}}}`, `{"model":{"name":"base","props":{"sse":true}},"qualified":true}`} {
		_, err = ExpandedCPUModelSHA256("qemu64", []byte(body))
		require.Error(t, err)
	}
	_, err = ExpandedCPUModelSHA256("host", first)
	require.Error(t, err)
	_, err = ExpandedCPUModelSHA256("max", first)
	require.Error(t, err)
}
func TestPortableAcceleratorCannotBeLostOrSilentlyChanged(t *testing.T) {
	for _, mode := range []string{"kvm", "tcg", "", "auto", "kvm:tcg"} {
		d := definitionFixture()
		d.QEMU.Accelerator = mode
		err := d.Validate()
		if mode == "kvm" || mode == "tcg" {
			require.NoError(t, err)
		} else {
			require.Error(t, err)
		}
	}
}
