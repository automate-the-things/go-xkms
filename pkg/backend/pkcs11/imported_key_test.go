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

	"github.com/jeremyhahn/go-xkms/internal/softhsmtest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/secrettest"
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

// failingQueries are the queries of a probe that testdata/keyrole_module.c can
// fail: the mechanism list, the flags of the one step and the token's identity.
var failingQueries = []string{"list", "info", "token"}

// probeWhileFailing probes the token of b once more while the module fails the
// query, which it goes on doing until the returned function is called.
func probeWhileFailing(t *testing.T, b *Backend, query string) func() {
	t.Helper()

	t.Setenv("XKMS_KEYROLE_FAIL", query)
	b.mu.Lock()
	defer b.mu.Unlock()
	b.probeQuantumMechanisms()
	return func() { t.Setenv("XKMS_KEYROLE_FAIL", "") }
}

// requireProbeFailed checks that err reports the failed query, and not a token
// that lacks a mechanism.
func requireProbeFailed(t *testing.T, err error) {
	t.Helper()

	require.ErrorIs(t, err, pkcs11.Error(pkcs11.CKR_DEVICE_ERROR))
	require.NotErrorIs(t, err, backend.ErrOperationNotSupported)
}

// TestImport_FailedProbeKeepsTheAESKeyInTheToken imports into a token that has
// both ways and a wrapping key that allows both. While a query fails, no import
// takes place in either way; once the token answers, the import is the one step.
func TestImport_FailedProbeKeepsTheAESKeyInTheToken(t *testing.T) {
	for _, query := range failingQueries {
		t.Run(query, func(t *testing.T) {
			ctx := context.Background()
			recorded := recordOneStep(t)
			b := loginToKeyRole(t, "keyrole-bothways")
			_, err := generateRSAWrappingKeyPair(b.pool, []byte(wrappingKeyLabel), wrappingKeySize, false)
			require.NoError(t, err)
			attrs := aesAttributes("after-failed-probe", false)
			params, err := b.GetImportParameters(ctx, attrs, tokenHybridAlgorithm)
			require.NoError(t, err)
			material := randomAESKey(t)
			wrapped := wrapAsKeyOwner(t, b, material, params)

			answer := probeWhileFailing(t, b, query)
			for range 2 {
				requireProbeFailed(t, b.ImportKey(ctx, attrs, wrapped))
			}
			require.Empty(t, recorded(), "the wrapped key went to the token")

			answer()
			require.NoError(t, b.ImportKey(ctx, attrs, wrapped))
			assert.Equal(t, oneStepSHA1, recorded())
			assertTokenHoldsKey(t, b, attrs, material)
		})
	}
}

// TestGetImportParameters_FailedProbeMakesNoWrappingKey asks for a wrapping key
// while a query fails: none is made. Once the token answers, the key is made
// for the one step and may not decrypt.
func TestGetImportParameters_FailedProbeMakesNoWrappingKey(t *testing.T) {
	ctx := context.Background()
	attrs := aesAttributes("no-wrapping-key", false)
	b := loginToKeyRole(t, "keyrole-bothways")
	var answer func()
	for _, query := range failingQueries {
		answer = probeWhileFailing(t, b, query)
		params, err := b.GetImportParameters(ctx, attrs, tokenHybridAlgorithm)
		requireProbeFailed(t, err)
		require.Nil(t, params)
	}

	answer()
	session := openIntrospectionSession(t, b)
	require.Empty(t, findAllObjects(t, b, session, []*pkcs11.Attribute{
		pkcs11.NewAttribute(pkcs11.CKA_LABEL, []byte(wrappingKeyLabel)),
	}))

	_, err := b.GetImportParameters(ctx, attrs, tokenHybridAlgorithm)
	require.NoError(t, err)
	_, private := roleFlags(t, b, []byte(wrappingKeyLabel))
	assert.Equal(t, []bool{true, false, false}, private, "UNWRAP, DECRYPT, SIGN")
}

// TestImportAndExport_UseThePoolToken injects a pool on one token into a
// backend whose configuration names another. The import and the export work on
// the pool's token and leave the configured one as it was.
func TestImportAndExport_UseThePoolToken(t *testing.T) {
	ctx := context.Background()
	configured := softhsmtest.Provision(t, "configured-token")
	pooled := softhsmtest.AddToken(t, configured, "pooled-token")
	owner := loginTo(t, configured)

	config := testConfig(configured.Library, configured.Label)
	config.PIN = secrettest.Literal(t, []byte(configured.UserPIN))
	b, err := NewBackend(config)
	require.NoError(t, err)
	b.SetSessionPool(poolOn(t, owner.p11ctx, pooled))
	onPooled := &Backend{config: &Config{TokenLabel: pooled.Label}, p11ctx: owner.p11ctx}

	secret := aesAttributes("pooled-aes", true)
	material := importAESKey(t, b, secret, tokenHybridAlgorithm)
	exported, err := b.ExportKey(ctx, secret, tokenOAEPAlgorithm)
	require.NoError(t, err)
	assert.Equal(t, material, decryptInHSM(t, onPooled, exported.WrappedKey))

	assert.Empty(t, findAllObjects(t, owner, openIntrospectionSession(t, owner), nil),
		"the configured token was used")
}
