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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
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

// algorithmRecorder records the algorithm of every Key Vault sign request.
type algorithmRecorder struct {
	KeyVaultClient
	mu   sync.Mutex
	algs []azkeys.SignatureAlgorithm
}

func (r *algorithmRecorder) Sign(ctx context.Context, name, version string, params azkeys.SignParameters, opts *azkeys.SignOptions) (azkeys.SignResponse, error) {
	r.mu.Lock()
	if params.Algorithm != nil {
		r.algs = append(r.algs, *params.Algorithm)
	}
	r.mu.Unlock()
	return r.KeyVaultClient.Sign(ctx, name, version, params, opts)
}

func (r *algorithmRecorder) last() azkeys.SignatureAlgorithm {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.algs) == 0 {
		return ""
	}
	return r.algs[len(r.algs)-1]
}

// TestSigner_HonorsSuppliedHash checks that the signer sends Key Vault the
// algorithm of the hash named in SignerOpts when the key's attributes carry
// no Hash (as Azure ListKeys returns them): a SHA-384 digest is ES384 or
// RS384, a SHA-512 digest is ES512 or RS512, never the ES256/RS256 default.
func TestSigner_HonorsSuppliedHash(t *testing.T) {
	cases := []struct {
		name  string
		attrs *types.KeyAttributes
		opts  crypto.SignerOpts
		want  azkeys.SignatureAlgorithm
	}{
		{
			name:  "P-384 SHA-384",
			attrs: &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()}},
			opts:  crypto.SHA384,
			want:  azkeys.SignatureAlgorithmES384,
		},
		{
			name:  "P-521 SHA-512",
			attrs: &types.KeyAttributes{KeyAlgorithm: x509.ECDSA, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P521()}},
			opts:  crypto.SHA512,
			want:  azkeys.SignatureAlgorithmES512,
		},
		{
			name:  "RSA PKCS#1 v1.5 SHA-384",
			attrs: &types.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 2048}},
			opts:  crypto.SHA384,
			want:  azkeys.SignatureAlgorithmRS384,
		},
		{
			name:  "RSA PSS SHA-512",
			attrs: &types.KeyAttributes{KeyAlgorithm: x509.RSA, RSAAttributes: &types.RSAAttributes{KeySize: 2048}},
			opts:  &rsa.PSSOptions{Hash: crypto.SHA512, SaltLength: rsa.PSSSaltLengthEqualsHash},
			want:  azkeys.SignatureAlgorithmPS512,
		},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			rec := &algorithmRecorder{KeyVaultClient: NewMockKeyVaultClient()}
			b, err := NewBackendWithClient(&Config{
				VaultURL:    "https://test-vault.vault.azure.net/",
				KeyStorage:  storage.New(),
				CertStorage: storage.New(),
			}, rec)
			require.NoError(t, err)

			tc.attrs.CN = "hash-" + string(tc.want)
			tc.attrs.KeyType = backend.KEY_TYPE_SIGNING
			tc.attrs.StoreType = backend.STORE_AZUREKV
			_, err = b.CreateKey(tc.attrs)
			require.NoError(t, err)

			// The signer is built from attributes without Hash, as a
			// listing returns them.
			listed := *tc.attrs
			listed.Hash = 0
			signer, err := b.Signer(context.Background(), &listed)
			require.NoError(t, err)

			h := tc.opts.HashFunc().New()
			h.Write([]byte("release CoRIM"))
			digest := h.Sum(nil)
			sig, err := signer.Sign(rand.Reader, digest, tc.opts)
			require.NoError(t, err)
			require.Equal(t, tc.want, rec.last())

			switch pub := signer.Public().(type) {
			case *ecdsa.PublicKey:
				require.True(t, ecdsa.VerifyASN1(pub, digest, sig))
			case *rsa.PublicKey:
				if pss, ok := tc.opts.(*rsa.PSSOptions); ok {
					require.NoError(t, rsa.VerifyPSS(pub, pss.Hash, digest, sig, &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthAuto}))
				} else {
					require.NoError(t, rsa.VerifyPKCS1v15(pub, tc.opts.HashFunc(), digest, sig))
				}
			}
		})
	}
}

// TestSigner_PSSSaltLength checks that an RSA-PSS request for a salt length Key
// Vault does not make (its salt is as long as the hash) is refused with
// backend.ErrInvalidAlgorithm before a request is sent, and that the hash's
// length, by number or by either crypto/rsa sentinel, signs with that salt.
func TestSigner_PSSSaltLength(t *testing.T) {
	rec := &algorithmRecorder{KeyVaultClient: NewMockKeyVaultClient()}
	b, err := NewBackendWithClient(&Config{
		VaultURL:    "https://test-vault.vault.azure.net/",
		KeyStorage:  storage.New(),
		CertStorage: storage.New(),
	}, rec)
	require.NoError(t, err)
	attrs := &types.KeyAttributes{
		CN:            "pss-salt",
		KeyType:       backend.KEY_TYPE_SIGNING,
		StoreType:     backend.STORE_AZUREKV,
		KeyAlgorithm:  x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: 2048},
	}
	_, err = b.CreateKey(attrs)
	require.NoError(t, err)
	signer, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)
	pub, ok := signer.Public().(*rsa.PublicKey)
	require.True(t, ok)

	for _, hash := range []crypto.Hash{crypto.SHA256, crypto.SHA384, crypto.SHA512} {
		h := hash.New()
		h.Write([]byte("message"))
		digest := h.Sum(nil)
		for _, length := range []int{-2, 1, hash.Size() - 1, hash.Size() + 1} {
			rec.algs = nil
			_, err := signer.Sign(rand.Reader, digest, &rsa.PSSOptions{Hash: hash, SaltLength: length})
			require.ErrorIs(t, err, backend.ErrInvalidAlgorithm, "%v, salt length %d", hash, length)
			require.Empty(t, rec.algs, "a refused salt length must not reach Key Vault")
		}
		for _, length := range []int{rsa.PSSSaltLengthEqualsHash, rsa.PSSSaltLengthAuto, hash.Size()} {
			sig, err := signer.Sign(rand.Reader, digest, &rsa.PSSOptions{Hash: hash, SaltLength: length})
			require.NoError(t, err, "%v, salt length %d", hash, length)
			require.NoError(t, rsa.VerifyPSS(pub, hash, digest, sig, &rsa.PSSOptions{SaltLength: hash.Size()}))
		}
	}
}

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
