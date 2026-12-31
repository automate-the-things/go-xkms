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

//go:build pkcs11

package pkcs11

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"testing"

	"github.com/miekg/pkcs11"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// rsaAttributes describes an RSA key to import.
func rsaAttributes(cn string) *types.KeyAttributes {
	return &types.KeyAttributes{
		CN: cn, KeyType: backend.KEY_TYPE_TLS, KeyAlgorithm: x509.RSA,
		RSAAttributes: &types.RSAAttributes{KeySize: rsaTestKeySize}, StoreType: backend.STORE_PKCS11,
	}
}

// requireSigns has the token sign with the key of attrs, found by its key ID,
// and verifies the signature with the public key of the key that went in.
func requireSigns(t *testing.T, b *Backend, attrs *types.KeyAttributes, want *rsa.PublicKey) {
	t.Helper()

	signer, err := b.Signer(context.Background(), attrs)
	require.NoError(t, err)
	require.True(t, want.Equal(signer.Public()), "the signer reports another public key")
	digest := sha256.Sum256([]byte("signed by the imported key"))
	signature, err := signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	require.NoError(t, err)
	require.NoError(t, rsa.VerifyPKCS1v15(want, crypto.SHA256, digest[:], signature))
}

// TestImport_RSAKeySignsThroughSigner proves an imported RSA key signs by its
// key ID, whether the token unwrapped it in one step or in two, and that its
// deletion leaves no object behind.
func TestImport_RSAKeySignsThroughSigner(t *testing.T) {
	for _, label := range []string{"keyrole-onestep", "keyrole-twosteps"} {
		t.Run(label, func(t *testing.T) {
			b := loginToKeyRole(t, label)
			attrs := rsaAttributes("imported-signer")
			key, err := rsa.GenerateKey(rand.Reader, rsaTestKeySize)
			require.NoError(t, err)

			session, _ := importPrivate(t, b, attrs, tokenHybridAlgorithm, key)
			requireSigns(t, b, attrs, &key.PublicKey)

			require.NoError(t, b.DeleteKey(context.Background(), attrs))
			assert.Empty(t, findAllObjects(t, b, session, []*pkcs11.Attribute{
				pkcs11.NewAttribute(pkcs11.CKA_ID, []byte(createKeyID(attrs))),
			}))
		})
	}
}
