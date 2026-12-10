package agent

import (
	"crypto/ed25519"
	"crypto/rand"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/require"
)

func TestPrewarmMailboxRequiresCanonicalWorkerKey(t *testing.T) {
	public, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	canonical := base64.RawURLEncoding.EncodeToString(public)
	got, err := decodePrewarmOwnerPublicKey(canonical)
	require.NoError(t, err)
	require.Equal(t, public, got)
	for _, invalid := range []string{"", canonical + "=", canonical + "\n", base64.RawURLEncoding.EncodeToString(make([]byte, ed25519.PublicKeySize))} {
		_, err := decodePrewarmOwnerPublicKey(invalid)
		require.Error(t, err)
	}
}
