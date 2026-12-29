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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/google/go-tpm/tpm2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// TestSigner_RefusesAReplacedKey replaces the key after its signer was
// resolved and before the signer loads it, as a rotation in another goroutine
// can. The signer shows the old public key, so it must not sign with the new
// key. A signer resolved afterwards signs.
func TestSigner_RefusesAReplacedKey(t *testing.T) {
	tests := map[string]func() *types.KeyAttributes{
		"ECDSA": func() *types.KeyAttributes {
			return &types.KeyAttributes{
				CN:            "replaced-ecdsa",
				KeyAlgorithm:  x509.ECDSA,
				KeyType:       types.KeyTypeSigning,
				StoreType:     types.StoreTPM2,
				ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()},
			}
		},
		"RSA": func() *types.KeyAttributes {
			return &types.KeyAttributes{
				CN:            "replaced-rsa",
				KeyAlgorithm:  x509.RSA,
				KeyType:       types.KeyTypeSigning,
				StoreType:     types.StoreTPM2,
				Hash:          crypto.SHA256,
				RSAAttributes: &types.RSAAttributes{KeySize: 2048},
			}
		},
		"persistent handle": func() *types.KeyAttributes {
			return persistentKeyAttrs("replaced-persistent", tpm2.TPMHandle(0x81000120))
		},
	}
	for name, attrs := range tests {
		t.Run(name, func(t *testing.T) {
			b := simSigningBackend(t)
			ctx := context.Background()
			digest := sha256.Sum256([]byte("payload"))

			_, err := b.GenerateKey(ctx, attrs())
			require.NoError(t, err)
			stale, err := b.Signer(ctx, attrs())
			require.NoError(t, err)
			sig, err := stale.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.NoError(t, err, "the signer must sign while its key is there")
			require.True(t, verifies(stale.Public(), digest[:], sig))

			require.NoError(t, b.DeleteKey(ctx, attrs()))
			_, err = b.GenerateKey(ctx, attrs())
			require.NoError(t, err)

			sig, err = stale.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.ErrorIs(t, err, backend.ErrKeyNotFound)
			assert.Empty(t, sig, "nothing may be signed with the new key")

			fresh, err := b.Signer(ctx, attrs())
			require.NoError(t, err)
			sig, err = fresh.Sign(rand.Reader, digest[:], crypto.SHA256)
			require.NoError(t, err)
			assert.True(t, verifies(fresh.Public(), digest[:], sig))
			assert.False(t, verifies(stale.Public(), digest[:], sig), "the key must have been replaced")
		})
	}
}

// verifies reports whether sig is pub's signature of digest.
func verifies(pub crypto.PublicKey, digest, sig []byte) bool {
	switch key := pub.(type) {
	case *ecdsa.PublicKey:
		return ecdsa.VerifyASN1(key, digest, sig)
	case *rsa.PublicKey:
		return rsa.VerifyPKCS1v15(key, crypto.SHA256, digest, sig) == nil
	}
	return false
}
