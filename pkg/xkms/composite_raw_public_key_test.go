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

package xkms_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	backmocks "github.com/jeremyhahn/go-xkms/pkg/backend/mocks"
	"github.com/jeremyhahn/go-xkms/pkg/opaque"
	storagemocks "github.com/jeremyhahn/go-xkms/pkg/storage/mocks"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/require"
)

// rawPublicKeyBackend behaves as the Vault provider does: the private key
// never leaves the service, so GenerateKey and GetKey return the parsed public
// key itself, only the provider's signer signs, and the provider rotates a key
// itself.
type rawPublicKeyBackend struct {
	*backmocks.MockBackend
}

func (b *rawPublicKeyBackend) Type() types.BackendType { return types.BackendTypeVault }

// RotateKey puts a new key under the name of the old one.
func (b *rawPublicKeyBackend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	_, err := b.MockBackend.GenerateKey(ctx, attrs)
	return err
}

func (b *rawPublicKeyBackend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return rawPublicKey(b.MockBackend.GenerateKey(ctx, attrs))
}

func (b *rawPublicKeyBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return rawPublicKey(b.MockBackend.GetKey(ctx, attrs))
}

// rawPublicKey replaces a private key with its public half.
func rawPublicKey(key crypto.PrivateKey, err error) (crypto.PrivateKey, error) {
	if err != nil {
		return nil, err
	}
	return key.(crypto.Signer).Public(), nil
}

// TestComposite_ProviderReturnsRawPublicKey checks that generating, reading
// and rotating a key over a provider that returns the bare public key gives an
// opaque key with that public half, which signs through the provider (#3492).
func TestComposite_ProviderReturnsRawPublicKey(t *testing.T) {
	message := []byte("signed through the provider")
	digest := sha256.Sum256(message)

	tests := []struct {
		name     string
		attrs    types.KeyAttributes
		generate func(xkms.Backend, context.Context, *types.KeyAttributes) (crypto.PrivateKey, error)
		input    []byte
		hash     crypto.Hash
		verify   func(pub crypto.PublicKey, sig []byte) bool
	}{
		{
			name: "RSA",
			attrs: types.KeyAttributes{
				KeyAlgorithm:  x509.RSA,
				RSAAttributes: &types.RSAAttributes{KeySize: 2048},
			},
			generate: xkms.Backend.GenerateRSA,
			input:    digest[:],
			hash:     crypto.SHA256,
			verify: func(pub crypto.PublicKey, sig []byte) bool {
				key, ok := pub.(*rsa.PublicKey)
				return ok && rsa.VerifyPKCS1v15(key, crypto.SHA256, digest[:], sig) == nil
			},
		},
		{
			name: "ECDSA",
			attrs: types.KeyAttributes{
				KeyAlgorithm:  x509.ECDSA,
				ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
			},
			generate: xkms.Backend.GenerateECDSA,
			input:    digest[:],
			hash:     crypto.SHA256,
			verify: func(pub crypto.PublicKey, sig []byte) bool {
				key, ok := pub.(*ecdsa.PublicKey)
				return ok && ecdsa.VerifyASN1(key, digest[:], sig)
			},
		},
		{
			name:     "Ed25519",
			attrs:    types.KeyAttributes{KeyAlgorithm: x509.Ed25519},
			generate: xkms.Backend.GenerateEd25519,
			input:    message,
			hash:     crypto.Hash(0),
			verify: func(pub crypto.PublicKey, sig []byte) bool {
				key, ok := pub.(ed25519.PublicKey)
				return ok && ed25519.Verify(key, message, sig)
			},
		},
	}
	operations := []struct {
		name string
		// run returns the key under test; a key with these attributes exists
		// in the provider unless generates is set.
		run       func(xkms.Backend, context.Context, *types.KeyAttributes) (crypto.PrivateKey, error)
		generates bool
		// rotates is set when the key returned must be a new one.
		rotates bool
	}{
		{name: "generate", generates: true},
		{name: "get", run: xkms.Backend.GetKey},
		{name: "rotate", run: xkms.Backend.RotateKey, rotates: true},
	}

	for _, tc := range tests {
		for _, op := range operations {
			t.Run(tc.name+"/"+op.name, func(t *testing.T) {
				ctx := context.Background()
				provider := &rawPublicKeyBackend{MockBackend: backmocks.NewMockBackend()}
				ks, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storagemocks.NewMockCertStorage()})
				require.NoError(t, err)

				attrs := tc.attrs
				attrs.CN = "raw-public-key"
				attrs.KeyType = backend.KEY_TYPE_SIGNING
				attrs.StoreType = backend.STORE_SW

				run := op.run
				var old crypto.PrivateKey
				if op.generates {
					run = tc.generate
				} else {
					old, err = provider.GenerateKey(ctx, &attrs)
					require.NoError(t, err)
				}
				key, err := run(ks, ctx, &attrs)
				require.NoError(t, err)

				opaqueKey, ok := key.(opaque.OpaqueKey)
				require.True(t, ok, "got %T", key)
				held, err := provider.Signer(ctx, &attrs)
				require.NoError(t, err)
				require.Equal(t, held.Public(), opaqueKey.Public(), "the public half is the provider's")
				if op.rotates {
					require.NotEqual(t, old, opaqueKey.Public(), "the key is a new one")
				}

				signed := len(provider.SignerCalls)
				sig, err := opaqueKey.Sign(rand.Reader, tc.input, tc.hash)
				require.NoError(t, err)
				require.Len(t, provider.SignerCalls, signed+1, "the provider signs")
				require.True(t, tc.verify(opaqueKey.Public(), sig), "the signature verifies")
			})
		}
	}
}

// TestComposite_ProviderReturnsNoPublicKey checks that a provider value that
// is neither a key with a public half nor a usable public key is refused, on
// generate for each algorithm and on get.
func TestComposite_ProviderReturnsNoPublicKey(t *testing.T) {
	values := map[string]crypto.PrivateKey{
		"string":                 "a key",
		"bytes":                  make([]byte, ed25519.PublicKeySize),
		"RSA key by value":       rsa.PublicKey{},
		"nil RSA public key":     (*rsa.PublicKey)(nil),
		"nil ECDSA public key":   (*ecdsa.PublicKey)(nil),
		"nil Ed25519 public key": ed25519.PublicKey(nil),
		"short Ed25519 key":      make(ed25519.PublicKey, ed25519.PublicKeySize-1),
	}
	operations := map[string]func(xkms.Backend, context.Context, *types.KeyAttributes) (crypto.PrivateKey, error){
		"GenerateRSA":     xkms.Backend.GenerateRSA,
		"GenerateECDSA":   xkms.Backend.GenerateECDSA,
		"GenerateEd25519": xkms.Backend.GenerateEd25519,
		"GetKey":          xkms.Backend.GetKey,
	}
	for valueName, value := range values {
		for opName, run := range operations {
			t.Run(valueName+"/"+opName, func(t *testing.T) {
				provider := backmocks.NewMockBackend()
				provider.GenerateKeyFunc = func(*types.KeyAttributes) (crypto.PrivateKey, error) { return value, nil }
				provider.GetKeyFunc = func(*types.KeyAttributes) (crypto.PrivateKey, error) { return value, nil }
				ks, err := xkms.New(&xkms.BackendConfig{Backend: provider, CertStorage: storagemocks.NewMockCertStorage()})
				require.NoError(t, err)

				_, err = run(ks, context.Background(), &types.KeyAttributes{
					CN:        "no-public-key",
					KeyType:   backend.KEY_TYPE_SIGNING,
					StoreType: backend.STORE_SW,
				})
				var noPublicKey *xkms.ErrPublicKeyExtraction
				require.ErrorAs(t, err, &noPublicKey)
			})
		}
	}
}
