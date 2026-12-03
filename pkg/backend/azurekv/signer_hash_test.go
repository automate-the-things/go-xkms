// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
// 1. GNU Affero General Public License v3.0 (AGPL-3.0)
//    See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
// 2. Commercial License
//    Contact licensing@automatethethings.com for commercial licensing options.

//go:build azurekv

package azurekv

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"sync"
	"testing"

	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/stretchr/testify/require"
	gossh "golang.org/x/crypto/ssh"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// recordingKeyVaultClient records the signature algorithm of each Sign
// request before passing it to the mock.
type recordingKeyVaultClient struct {
	*MockKeyVaultClient
	mu         sync.Mutex
	algorithms []azkeys.SignatureAlgorithm
}

func (c *recordingKeyVaultClient) Sign(ctx context.Context, keyName, keyVersion string, params azkeys.SignParameters, options *azkeys.SignOptions) (azkeys.SignResponse, error) {
	c.mu.Lock()
	if params.Algorithm != nil {
		c.algorithms = append(c.algorithms, *params.Algorithm)
	}
	c.mu.Unlock()
	return c.MockKeyVaultClient.Sign(ctx, keyName, keyVersion, params, options)
}

func (c *recordingKeyVaultClient) take() []azkeys.SignatureAlgorithm {
	c.mu.Lock()
	defer c.mu.Unlock()
	got := c.algorithms
	c.algorithms = nil
	return got
}

// TestSigner_HonoursRequestedHash signs through the SSH signer bridge with
// each RSA SSH algorithm and checks that Key Vault is asked for the
// algorithm over the hash the caller requested (crypto.SignerOpts), not the
// key's RS256 default, and that the signature verifies. SHA-1 (ssh-rsa),
// which Key Vault cannot sign with, is refused with
// backend.ErrInvalidAlgorithm before a request is sent.
func TestSigner_HonoursRequestedHash(t *testing.T) {
	client := &recordingKeyVaultClient{MockKeyVaultClient: NewMockKeyVaultClient()}
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, client)
	require.NoError(t, err)

	attrs := &types.KeyAttributes{
		CN:            "ssh-rsa-hash",
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_AZUREKV,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	_, err = b.CreateKey(attrs)
	require.NoError(t, err)
	cs, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)
	sshSigner, err := gossh.NewSignerFromSigner(cs)
	require.NoError(t, err)
	as, ok := sshSigner.(gossh.AlgorithmSigner)
	require.True(t, ok)

	data := []byte("ssh session data")
	for algorithm, want := range map[string]azkeys.SignatureAlgorithm{
		gossh.KeyAlgoRSASHA256: azkeys.SignatureAlgorithmRS256,
		gossh.KeyAlgoRSASHA512: azkeys.SignatureAlgorithmRS512,
	} {
		client.take()
		sig, err := as.SignWithAlgorithm(rand.Reader, data, algorithm)
		require.NoError(t, err, algorithm)
		require.Equal(t, algorithm, sig.Format)
		require.NoError(t, sshSigner.PublicKey().Verify(data, sig), algorithm)
		require.Equal(t, []azkeys.SignatureAlgorithm{want}, client.take(), algorithm)
	}

	// The backend guard itself, on a SHA-1 digest: the x/crypto ssh-rsa path
	// would hash SHA-1 first, which GODEBUG=fips140=only refuses before
	// Sign runs (the SDK's FIPS test covers that refusal).
	_, err = cs.Sign(rand.Reader, make([]byte, crypto.SHA1.Size()), crypto.SHA1)
	require.ErrorIs(t, err, backend.ErrInvalidAlgorithm)
	require.Empty(t, client.take(), "a refused hash must not reach Key Vault")
}
