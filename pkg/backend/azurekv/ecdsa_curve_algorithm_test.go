// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC

//go:build azurekv

package azurekv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// algorithmRecordingClient records the algorithm of every Sign request.
type algorithmRecordingClient struct {
	*MockKeyVaultClient
	mu         sync.Mutex
	algorithms []azkeys.SignatureAlgorithm
}

func (c *algorithmRecordingClient) Sign(ctx context.Context, name, version string, params azkeys.SignParameters, options *azkeys.SignOptions) (azkeys.SignResponse, error) {
	c.mu.Lock()
	if params.Algorithm != nil {
		c.algorithms = append(c.algorithms, *params.Algorithm)
	}
	c.mu.Unlock()
	return c.MockKeyVaultClient.Sign(ctx, name, version, params, options)
}

func (c *algorithmRecordingClient) sent() []azkeys.SignatureAlgorithm {
	c.mu.Lock()
	defer c.mu.Unlock()
	return append([]azkeys.SignatureAlgorithm(nil), c.algorithms...)
}

// An ECDSA signer whose attributes name no hash (as the SSH provider's do)
// signs with the algorithm of the key's curve, and refuses a hash that does
// not match it with the typed algorithm error.
func TestSigner_ECDSAHashedUsesCurveAlgorithm(t *testing.T) {
	cases := []struct {
		name  string
		curve elliptic.Curve
		hash  crypto.Hash
		want  azkeys.SignatureAlgorithm
		wrong crypto.Hash
	}{
		{name: "P-256", curve: elliptic.P256(), hash: crypto.SHA256, want: azkeys.SignatureAlgorithmES256, wrong: crypto.SHA384},
		{name: "P-384", curve: elliptic.P384(), hash: crypto.SHA384, want: azkeys.SignatureAlgorithmES384, wrong: crypto.SHA256},
		{name: "P-521", curve: elliptic.P521(), hash: crypto.SHA512, want: azkeys.SignatureAlgorithmES512, wrong: crypto.SHA256},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			client := &algorithmRecordingClient{MockKeyVaultClient: NewMockKeyVaultClient()}
			b, err := NewBackendWithClients(&Config{
				VaultURL:    "https://test-vault.vault.azure.net/",
				KeyStorage:  storage.New(),
				CertStorage: storage.New(),
			}, client, NewMockSecretsClient())
			require.NoError(t, err)

			attrs := &types.KeyAttributes{
				CN:            "ssh-ecdsa-" + tc.name,
				KeyType:       backend.KEY_TYPE_SIGNING,
				StoreType:     backend.STORE_AZUREKV,
				KeyAlgorithm:  x509.ECDSA,
				ECCAttributes: &types.ECCAttributes{Curve: tc.curve},
			}
			_, err = b.CreateKey(attrs)
			require.NoError(t, err)

			signer, err := b.Signer(context.Background(), attrs)
			require.NoError(t, err)
			pub, ok := signer.Public().(*ecdsa.PublicKey)
			require.True(t, ok)

			h := tc.hash.New()
			h.Write([]byte("ssh session data"))
			digest := h.Sum(nil)
			sig, err := signer.Sign(rand.Reader, digest, tc.hash)
			require.NoError(t, err)
			require.True(t, ecdsa.VerifyASN1(pub, digest, sig), "signature must verify over the digest")
			require.Equal(t, []azkeys.SignatureAlgorithm{tc.want}, client.sent())

			wrong := tc.wrong.New()
			wrong.Write([]byte("ssh session data"))
			_, err = signer.Sign(rand.Reader, wrong.Sum(nil), tc.wrong)
			require.ErrorIs(t, err, ErrInvalidAlgorithm)
			require.Len(t, client.sent(), 1, "a mismatched hash must be refused before the request is sent")
		})
	}
}
