// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package jwt

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"errors"
	"io"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/golang-jwt/jwt/v5"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ========================================================================
// Test AlgorithmFromKeyAttributes
// ========================================================================

func TestAlgorithmFromKeyAttributes_AllAlgorithms(t *testing.T) {
	testCases := []struct {
		name      string
		sigAlgo   x509.SignatureAlgorithm
		expected  string
		expectErr bool
	}{
		{"PureEd25519", x509.PureEd25519, "EdDSA", false},
		{"SHA256WithRSAPSS", x509.SHA256WithRSAPSS, "PS256", false},
		{"SHA384WithRSAPSS", x509.SHA384WithRSAPSS, "PS384", false},
		{"SHA512WithRSAPSS", x509.SHA512WithRSAPSS, "PS512", false},
		{"ECDSAWithSHA256", x509.ECDSAWithSHA256, "ES256", false},
		{"ECDSAWithSHA384", x509.ECDSAWithSHA384, "ES384", false},
		{"ECDSAWithSHA512", x509.ECDSAWithSHA512, "ES512", false},
		{"SHA256WithRSA", x509.SHA256WithRSA, "RS256", false},
		{"SHA384WithRSA", x509.SHA384WithRSA, "RS384", false},
		{"SHA512WithRSA", x509.SHA512WithRSA, "RS512", false},
		{"Invalid", x509.MD5WithRSA, "", true},
		{"UnknownAlgorithm", x509.SignatureAlgorithm(999), "", true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			keyAttrs := &types.KeyAttributes{
				SignatureAlgorithm: tc.sigAlgo,
			}
			result, err := AlgorithmFromKeyAttributes(keyAttrs)
			if tc.expectErr {
				assert.Error(t, err)
				assert.Equal(t, ErrInvalidSignatureAlgorithm, err)
			} else {
				assert.NoError(t, err)
				assert.Equal(t, tc.expected, result)
			}
		})
	}
}

// ========================================================================
// Test NewSigningMethodSigner
// ========================================================================

func TestNewSigningMethodSigner_RSA(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)
	assert.NotNil(t, signer)
	assert.Equal(t, "RS256", signer.Alg())
	assert.False(t, signer.isPSS)
}

func TestNewSigningMethodSigner_PSS(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSAPSS,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)
	assert.NotNil(t, signer)
	assert.Equal(t, "PS256", signer.Alg())
	assert.True(t, signer.isPSS)
}

func TestNewSigningMethodSigner_ECDSA(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)
	assert.NotNil(t, signer)
	assert.Equal(t, "ES256", signer.Alg())
}

func TestNewSigningMethodSigner_Ed25519(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.PureEd25519,
		KeyAlgorithm:       x509.Ed25519,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)
	assert.NotNil(t, signer)
	assert.Equal(t, "EdDSA", signer.Alg())
}

func TestNewSigningMethodSigner_InvalidAlgorithm(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.MD5WithRSA,
	}

	_, err := NewSigningMethodSigner(keyAttrs)
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidSignatureAlgorithm, err)
}

// ========================================================================
// Test Digest
// ========================================================================

// TestNewSigningMethodSigner_Hash pins that the hash follows the algorithm:
// attributes that name no hash sign a token golang-jwt's own method verifies,
// and attributes that name another hash are refused.
func TestNewSigningMethodSigner_Hash(t *testing.T) {
	ecKey := func(curve elliptic.Curve) crypto.Signer {
		key, err := ecdsa.GenerateKey(curve, rand.Reader)
		require.NoError(t, err)
		return key
	}
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	unset := []struct {
		alg     string
		sigAlgo x509.SignatureAlgorithm
		keyAlgo x509.PublicKeyAlgorithm
		key     crypto.Signer
	}{
		{"ES256", x509.ECDSAWithSHA256, x509.ECDSA, ecKey(elliptic.P256())},
		{"ES384", x509.ECDSAWithSHA384, x509.ECDSA, ecKey(elliptic.P384())},
		{"ES512", x509.ECDSAWithSHA512, x509.ECDSA, ecKey(elliptic.P521())},
		{"EdDSA", x509.PureEd25519, x509.Ed25519, edKey},
		{"RS256", x509.SHA256WithRSA, x509.RSA, rsaKey},
		{"PS384", x509.SHA384WithRSAPSS, x509.RSA, rsaKey},
	}
	for _, tc := range unset {
		t.Run(tc.alg+" with no hash", func(t *testing.T) {
			attrs := &types.KeyAttributes{SignatureAlgorithm: tc.sigAlgo, KeyAlgorithm: tc.keyAlgo}
			var signed string
			require.NotPanics(t, func() {
				var signErr error
				signed, signErr = (&Signer{}).SignWithSigner(tc.key, jwt.MapClaims{"sub": "alice"}, attrs)
				require.NoError(t, signErr)
			})

			// GetSigningMethod returns golang-jwt's own implementation.
			parts := strings.Split(signed, ".")
			require.Len(t, parts, 3)
			sig, err := base64.RawURLEncoding.DecodeString(parts[2])
			require.NoError(t, err)
			require.NoError(t, jwt.GetSigningMethod(tc.alg).Verify(parts[0]+"."+parts[1], sig, tc.key.Public()))
		})
	}

	mismatched := []struct {
		alg     string
		sigAlgo x509.SignatureAlgorithm
		keyAlgo x509.PublicKeyAlgorithm
		hash    crypto.Hash
	}{
		{"ES256", x509.ECDSAWithSHA256, x509.ECDSA, crypto.SHA384},
		{"RS512", x509.SHA512WithRSA, x509.RSA, crypto.SHA256},
		{"EdDSA", x509.PureEd25519, x509.Ed25519, crypto.SHA512},
	}
	for _, tc := range mismatched {
		t.Run(tc.alg+" with "+tc.hash.String(), func(t *testing.T) {
			method, err := NewSigningMethodSigner(&types.KeyAttributes{
				SignatureAlgorithm: tc.sigAlgo,
				KeyAlgorithm:       tc.keyAlgo,
				Hash:               tc.hash,
			})
			require.ErrorIs(t, err, ErrInvalidSignatureAlgorithm)
			assert.ErrorContains(t, err, tc.alg)
			assert.ErrorContains(t, err, tc.hash.String())
			assert.Nil(t, method)
		})
	}
}

// TestSigningMethodSigner_AlgorithmDecidesForm: attributes that name the
// signature algorithm but no key algorithm still sign in the form the
// algorithm fixes: raw r||s for ES*, the unhashed message for EdDSA.
func TestSigningMethodSigner_AlgorithmDecidesForm(t *testing.T) {
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	const signingString = "header.payload"
	digest := sha256.Sum256([]byte(signingString))
	for _, tc := range []struct {
		alg        string
		sigAlgo    x509.SignatureAlgorithm
		key        crypto.Signer
		wantDigest []byte
	}{
		{"ES256", x509.ECDSAWithSHA256, ecKey, digest[:]},
		{"EdDSA", x509.PureEd25519, edKey, []byte(signingString)},
	} {
		t.Run(tc.alg, func(t *testing.T) {
			method, err := NewSigningMethodSigner(&types.KeyAttributes{SignatureAlgorithm: tc.sigAlgo})
			require.NoError(t, err)
			require.NotPanics(t, func() {
				got, err := method.Digest(signingString)
				require.NoError(t, err)
				assert.Equal(t, tc.wantDigest, got)

				sig, err := method.Sign(signingString, tc.key)
				require.NoError(t, err)
				// GetSigningMethod returns golang-jwt's own implementation.
				require.NoError(t, jwt.GetSigningMethod(tc.alg).Verify(signingString, sig, tc.key.Public()))
				require.NoError(t, method.Verify(signingString, sig, tc.key.Public()))
				require.ErrorIs(t, method.Verify("other", sig, tc.key.Public()), jwt.ErrSignatureInvalid)
			})
		})
	}
}

// TestNewSigningMethodSigner_NilAttributes pins that nil key attributes are an
// error, not a panic.
func TestNewSigningMethodSigner_NilAttributes(t *testing.T) {
	require.NotPanics(t, func() {
		method, err := NewSigningMethodSigner(nil)
		assert.ErrorIs(t, err, ErrInvalidSignatureAlgorithm)
		assert.Nil(t, method)
	})
	require.NotPanics(t, func() {
		alg, err := AlgorithmFromKeyAttributes(nil)
		assert.ErrorIs(t, err, ErrInvalidSignatureAlgorithm)
		assert.Empty(t, alg)
	})
}

func TestDigest_Ed25519_ReturnsRawMessage(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.PureEd25519,
		KeyAlgorithm:       x509.Ed25519,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	message := "test message"
	digest, err := signer.Digest(message)
	require.NoError(t, err)
	assert.Equal(t, []byte(message), digest)
}

func TestDigest_RSA_ReturnsHash(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	message := "test message"
	digest, err := signer.Digest(message)
	require.NoError(t, err)
	assert.Len(t, digest, 32) // SHA-256 produces 32 bytes
	assert.NotEqual(t, []byte(message), digest)
}

func TestDigest_SHA384(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA384WithRSA,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA384,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	digest, err := signer.Digest("test")
	require.NoError(t, err)
	assert.Len(t, digest, 48) // SHA-384 produces 48 bytes
}

func TestDigest_SHA512(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA512WithRSA,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA512,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	digest, err := signer.Digest("test")
	require.NoError(t, err)
	assert.Len(t, digest, 64) // SHA-512 produces 64 bytes
}

// ========================================================================
// Test Sign
// ========================================================================

func TestSign_RSA_PKCS1v15(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	signature, err := signer.Sign("test message", key)
	require.NoError(t, err)
	assert.NotEmpty(t, signature)
}

func TestSign_RSA_PSS(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSAPSS,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	signature, err := signer.Sign("test message", key)
	require.NoError(t, err)
	assert.NotEmpty(t, signature)
}

func TestSign_ECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		KeyAlgorithm:       x509.ECDSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	signature, err := signer.Sign("test message", key)
	require.NoError(t, err)
	assert.NotEmpty(t, signature)
}

func TestSign_Ed25519_SignatureLength(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.PureEd25519,
		KeyAlgorithm:       x509.Ed25519,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	signature, err := signer.Sign("test message", priv)
	require.NoError(t, err)
	assert.NotEmpty(t, signature)
	assert.Len(t, signature, 64) // Ed25519 signatures are 64 bytes
}

func TestSign_InvalidKey(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	_, err = signer.Sign("test", "not a valid key")
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidKey, err)
}

// ========================================================================
// Test Verify
// ========================================================================

func TestVerify_RSA_PKCS1v15(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	message := "test message"
	signature, err := signer.Sign(message, key)
	require.NoError(t, err)

	err = signer.Verify(message, signature, &key.PublicKey)
	assert.NoError(t, err)
}

func TestVerify_RSA_PSS(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSAPSS,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	message := "test message"
	signature, err := signer.Sign(message, key)
	require.NoError(t, err)

	err = signer.Verify(message, signature, &key.PublicKey)
	assert.NoError(t, err)
}

func TestVerify_ECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		KeyAlgorithm:       x509.ECDSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	message := "test message"
	signature, err := signer.Sign(message, key)
	require.NoError(t, err)

	err = signer.Verify(message, signature, &key.PublicKey)
	assert.NoError(t, err)
}

func TestVerify_Ed25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.PureEd25519,
		KeyAlgorithm:       x509.Ed25519,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	message := "test message"
	signature, err := signer.Sign(message, priv)
	require.NoError(t, err)

	err = signer.Verify(message, signature, pub)
	assert.NoError(t, err)
}

func TestVerify_InvalidPublicKey(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	err = signer.Verify("message", []byte("signature"), "not a public key")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported public key type")
}

func TestVerify_InvalidEd25519Key(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.PureEd25519,
		KeyAlgorithm:       x509.Ed25519,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	// Try to verify Ed25519 signature with RSA public key
	err = signer.Verify("message", []byte("signature"), &rsaKey.PublicKey)
	assert.Error(t, err)
	assert.Equal(t, ErrInvalidKey, err)
}

func TestVerify_InvalidSignature_RSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	err = signer.Verify("message", []byte("invalid signature"), &key.PublicKey)
	assert.Error(t, err)
}

func TestVerify_InvalidSignature_ECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		KeyAlgorithm:       x509.ECDSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	err = signer.Verify("message", []byte("invalid signature"), &key.PublicKey)
	assert.Error(t, err)
	assert.Equal(t, jwt.ErrSignatureInvalid, err)
}

func TestVerify_InvalidSignature_Ed25519(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.PureEd25519,
		KeyAlgorithm:       x509.Ed25519,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	err = signer.Verify("message", make([]byte, 64), pub)
	assert.Error(t, err)
	assert.Equal(t, jwt.ErrSignatureInvalid, err)
}

func TestVerify_UnsupportedKeyType(t *testing.T) {
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA256,
	}

	signer, err := NewSigningMethodSigner(keyAttrs)
	require.NoError(t, err)

	// Use a type that implements crypto.PublicKey but is not RSA/ECDSA/Ed25519
	// We'll use an ECDSA key to verify what should be RSA
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// The signature will be invalid but we're testing that the verify path handles ECDSA too
	err = signer.Verify("message", []byte("signature"), &ecdsaKey.PublicKey)
	// This should still fail since signature is invalid
	assert.Error(t, err)
}

// ========================================================================
// Test SignVerify End-to-End
// ========================================================================

func TestSignVerify_RoundTrip_AllAlgorithms(t *testing.T) {
	testCases := []struct {
		name    string
		keyGen  func() (crypto.Signer, crypto.PublicKey, error)
		sigAlgo x509.SignatureAlgorithm
		keyAlgo x509.PublicKeyAlgorithm
		hash    crypto.Hash
	}{
		{
			name: "RS256",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				k, err := rsa.GenerateKey(rand.Reader, 2048)
				return k, &k.PublicKey, err
			},
			sigAlgo: x509.SHA256WithRSA,
			keyAlgo: x509.RSA,
			hash:    crypto.SHA256,
		},
		{
			name: "RS384",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				k, err := rsa.GenerateKey(rand.Reader, 2048)
				return k, &k.PublicKey, err
			},
			sigAlgo: x509.SHA384WithRSA,
			keyAlgo: x509.RSA,
			hash:    crypto.SHA384,
		},
		{
			name: "RS512",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				k, err := rsa.GenerateKey(rand.Reader, 2048)
				return k, &k.PublicKey, err
			},
			sigAlgo: x509.SHA512WithRSA,
			keyAlgo: x509.RSA,
			hash:    crypto.SHA512,
		},
		{
			name: "PS256",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				k, err := rsa.GenerateKey(rand.Reader, 2048)
				return k, &k.PublicKey, err
			},
			sigAlgo: x509.SHA256WithRSAPSS,
			keyAlgo: x509.RSA,
			hash:    crypto.SHA256,
		},
		{
			name: "PS384",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				k, err := rsa.GenerateKey(rand.Reader, 2048)
				return k, &k.PublicKey, err
			},
			sigAlgo: x509.SHA384WithRSAPSS,
			keyAlgo: x509.RSA,
			hash:    crypto.SHA384,
		},
		{
			name: "PS512",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				k, err := rsa.GenerateKey(rand.Reader, 2048)
				return k, &k.PublicKey, err
			},
			sigAlgo: x509.SHA512WithRSAPSS,
			keyAlgo: x509.RSA,
			hash:    crypto.SHA512,
		},
		{
			name: "ES256",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
				return k, &k.PublicKey, err
			},
			sigAlgo: x509.ECDSAWithSHA256,
			keyAlgo: x509.ECDSA,
			hash:    crypto.SHA256,
		},
		{
			name: "ES384",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
				return k, &k.PublicKey, err
			},
			sigAlgo: x509.ECDSAWithSHA384,
			keyAlgo: x509.ECDSA,
			hash:    crypto.SHA384,
		},
		{
			name: "ES512",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				k, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
				return k, &k.PublicKey, err
			},
			sigAlgo: x509.ECDSAWithSHA512,
			keyAlgo: x509.ECDSA,
			hash:    crypto.SHA512,
		},
		{
			name: "EdDSA",
			keyGen: func() (crypto.Signer, crypto.PublicKey, error) {
				pub, priv, err := ed25519.GenerateKey(rand.Reader)
				return priv, pub, err
			},
			sigAlgo: x509.PureEd25519,
			keyAlgo: x509.Ed25519,
			hash:    crypto.Hash(0),
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			signer, pubKey, err := tc.keyGen()
			require.NoError(t, err)

			keyAttrs := &types.KeyAttributes{
				SignatureAlgorithm: tc.sigAlgo,
				KeyAlgorithm:       tc.keyAlgo,
				Hash:               tc.hash,
			}

			method, err := NewSigningMethodSigner(keyAttrs)
			require.NoError(t, err)

			message := "This is a test message for signing"

			sig, err := method.Sign(message, signer)
			require.NoError(t, err)
			assert.NotEmpty(t, sig)

			err = method.Verify(message, sig, pubKey)
			assert.NoError(t, err)
		})
	}
}

// ========================================================================
// Test Alg
// ========================================================================

func TestAlg_ReturnsCorrectAlgorithm(t *testing.T) {
	testCases := []struct {
		sigAlgo  x509.SignatureAlgorithm
		expected string
	}{
		{x509.SHA256WithRSA, "RS256"},
		{x509.SHA384WithRSA, "RS384"},
		{x509.SHA512WithRSA, "RS512"},
		{x509.SHA256WithRSAPSS, "PS256"},
		{x509.SHA384WithRSAPSS, "PS384"},
		{x509.SHA512WithRSAPSS, "PS512"},
		{x509.ECDSAWithSHA256, "ES256"},
		{x509.ECDSAWithSHA384, "ES384"},
		{x509.ECDSAWithSHA512, "ES512"},
		{x509.PureEd25519, "EdDSA"},
	}

	for _, tc := range testCases {
		t.Run(tc.expected, func(t *testing.T) {
			keyAttrs := &types.KeyAttributes{
				SignatureAlgorithm: tc.sigAlgo,
			}
			method, err := NewSigningMethodSigner(keyAttrs)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, method.Alg())
		})
	}
}

// ========================================================================
// Test SignWithSigner and SignWithSignerAndKID
// ========================================================================

func TestSignWithSigner_Success(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA256,
	}

	s := &Signer{}
	claims := jwt.MapClaims{
		"sub":  "1234567890",
		"name": "Test User",
		"iat":  time.Now().Unix(),
	}

	token, err := s.SignWithSigner(key, claims, keyAttrs)
	require.NoError(t, err)
	assert.NotEmpty(t, token)

	// Verify the token has 3 parts (header.payload.signature)
	parts := strings.Split(token, ".")
	assert.Len(t, parts, 3)
}

func TestSignWithSigner_Ed25519(t *testing.T) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.PureEd25519,
		KeyAlgorithm:       x509.Ed25519,
	}

	s := &Signer{}
	claims := jwt.MapClaims{
		"sub": "1234567890",
	}

	token, err := s.SignWithSigner(priv, claims, keyAttrs)
	require.NoError(t, err)
	assert.NotEmpty(t, token)
}

func TestSignWithSigner_ECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.ECDSAWithSHA256,
		KeyAlgorithm:       x509.ECDSA,
		Hash:               crypto.SHA256,
	}

	s := &Signer{}
	claims := jwt.MapClaims{
		"sub": "1234567890",
	}

	token, err := s.SignWithSigner(key, claims, keyAttrs)
	require.NoError(t, err)
	assert.NotEmpty(t, token)
}

func TestSignWithSigner_InvalidKeyAttrs(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Use an unsupported algorithm
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.DSAWithSHA256,
	}

	s := &Signer{}
	claims := jwt.MapClaims{
		"sub": "1234567890",
	}

	_, err = s.SignWithSigner(key, claims, keyAttrs)
	assert.Error(t, err)
}

func TestSignWithSignerAndKID_Success(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.SHA256WithRSA,
		KeyAlgorithm:       x509.RSA,
		Hash:               crypto.SHA256,
	}

	s := &Signer{}
	claims := jwt.MapClaims{
		"sub": "1234567890",
	}

	kid := "my-key-id-123"
	token, err := s.SignWithSignerAndKID(key, claims, keyAttrs, kid)
	require.NoError(t, err)
	assert.NotEmpty(t, token)

	// Verify the token has 3 parts
	parts := strings.Split(token, ".")
	assert.Len(t, parts, 3)

	// Decode and verify the header contains the kid
	headerJSON, err := base64.RawURLEncoding.DecodeString(parts[0])
	require.NoError(t, err)

	var header map[string]interface{}
	err = json.Unmarshal(headerJSON, &header)
	require.NoError(t, err)
	assert.Equal(t, kid, header["kid"])
}

func TestSignWithSignerAndKID_InvalidKeyAttrs(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	// Use an unsupported algorithm
	keyAttrs := &types.KeyAttributes{
		SignatureAlgorithm: x509.DSAWithSHA256,
	}

	s := &Signer{}
	claims := jwt.MapClaims{
		"sub": "1234567890",
	}

	_, err = s.SignWithSignerAndKID(key, claims, keyAttrs, "kid")
	assert.Error(t, err)
}

// TestSignWithSigner_BackendHandle signs with the handles a software backend
// returns and verifies under the public half alone.
func TestSignWithSigner_BackendHandle(t *testing.T) {
	be, err := software.NewBackend(&software.Config{
		KeyStorage: storage.New(),
		Tracker:    backend.NewMemoryAEADTracker(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, be.Close()) })

	for _, tc := range []struct {
		alg   Algorithm
		attrs types.KeyAttributes
	}{
		{RS256, types.KeyAttributes{KeyAlgorithm: x509.RSA, SignatureAlgorithm: x509.SHA256WithRSA, Hash: crypto.SHA256, RSAAttributes: &types.RSAAttributes{KeySize: 2048}}},
		{PS256, types.KeyAttributes{KeyAlgorithm: x509.RSA, SignatureAlgorithm: x509.SHA256WithRSAPSS, Hash: crypto.SHA256, RSAAttributes: &types.RSAAttributes{KeySize: 2048}}},
		{ES256, types.KeyAttributes{KeyAlgorithm: x509.ECDSA, SignatureAlgorithm: x509.ECDSAWithSHA256, Hash: crypto.SHA256, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P256()}}},
		{ES384, types.KeyAttributes{KeyAlgorithm: x509.ECDSA, SignatureAlgorithm: x509.ECDSAWithSHA384, Hash: crypto.SHA384, ECCAttributes: &types.ECCAttributes{Curve: elliptic.P384()}}},
		{EdDSA, types.KeyAttributes{KeyAlgorithm: x509.Ed25519, SignatureAlgorithm: x509.PureEd25519}},
	} {
		t.Run(string(tc.alg), func(t *testing.T) {
			attrs := tc.attrs
			attrs.CN = "jwt-" + strings.ToLower(string(tc.alg))
			attrs.KeyType = types.KeyTypeSigning
			attrs.StoreType = types.StoreSoftware
			_, err := be.GenerateKey(t.Context(), &attrs)
			require.NoError(t, err)
			handle, err := be.Signer(t.Context(), &attrs)
			require.NoError(t, err)

			claims := jwt.MapClaims{"sub": "backend-user", "exp": time.Now().Add(time.Hour).Unix()}
			plain, err := NewSigner().SignWithSigner(handle, claims, &attrs)
			require.NoError(t, err)
			withKID, err := NewSigner().SignWithSignerAndKID(handle, claims, &attrs, attrs.CN)
			require.NoError(t, err)

			for _, tokenString := range []string{plain, withKID} {
				token, err := NewVerifier().Verify(tokenString, handle.Public())
				require.NoError(t, err)
				assert.Equal(t, string(tc.alg), token.Header["alg"])
				sub, err := token.Claims.GetSubject()
				require.NoError(t, err)
				assert.Equal(t, "backend-user", sub)
			}
			kid, err := ExtractKID(withKID)
			require.NoError(t, err)
			assert.Equal(t, attrs.CN, kid)
		})
	}
}

// digestRefusingSigner is a handle that hashes the message itself, as a phone
// key does: it signs through SignMessage and refuses a digest.
type digestRefusingSigner struct{ key crypto.Signer }

var errDigestRefused = errors.New("digest refused")

func (s digestRefusingSigner) Public() crypto.PublicKey { return s.key.Public() }

func (s digestRefusingSigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	return nil, errDigestRefused
}

func (s digestRefusingSigner) SignMessage(random io.Reader, msg []byte, opts crypto.SignerOpts) ([]byte, error) {
	return crypto.SignMessage(s.key, random, msg, opts)
}

// TestSignWithSigner_MessageSigner signs with handles that refuse a digest:
// they are given the whole signing input.
func TestSignWithSigner_MessageSigner(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	_, edKey, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	for _, tc := range []struct {
		alg     Algorithm
		sigAlgo x509.SignatureAlgorithm
		key     crypto.Signer
	}{
		{ES256, x509.ECDSAWithSHA256, ecKey},
		{RS256, x509.SHA256WithRSA, rsaKey},
		{PS256, x509.SHA256WithRSAPSS, rsaKey},
		{EdDSA, x509.PureEd25519, edKey},
	} {
		t.Run(string(tc.alg), func(t *testing.T) {
			handle := digestRefusingSigner{key: tc.key}
			attrs := &types.KeyAttributes{SignatureAlgorithm: tc.sigAlgo}
			claims := jwt.MapClaims{"sub": "phone-user"}
			plain, err := NewSigner().SignWithSigner(handle, claims, attrs)
			require.NoError(t, err)
			withKID, err := NewSigner().SignWithSignerAndKID(handle, claims, attrs, "phone-key")
			require.NoError(t, err)

			for _, signed := range []string{plain, withKID} {
				// GetSigningMethod returns golang-jwt's own implementation.
				parts := strings.Split(signed, ".")
				require.Len(t, parts, 3)
				sig, err := base64.RawURLEncoding.DecodeString(parts[2])
				require.NoError(t, err)
				require.NoError(t, jwt.GetSigningMethod(string(tc.alg)).Verify(parts[0]+"."+parts[1], sig, tc.key.Public()))
			}
		})
	}
}

// publicOnlySigner shows a public key and counts the requests to sign.
type publicOnlySigner struct {
	pub   crypto.PublicKey
	calls int
}

func (s *publicOnlySigner) Public() crypto.PublicKey { return s.pub }

func (s *publicOnlySigner) Sign(io.Reader, []byte, crypto.SignerOpts) ([]byte, error) {
	s.calls++
	return []byte("signature"), nil
}

// TestSignWithSigner_NilSigner gives both entry points a signer that holds
// nothing: it is refused before its public key is read.
func TestSignWithSigner_NilSigner(t *testing.T) {
	for _, tc := range []struct {
		name    string
		signer  crypto.Signer
		sigAlgo x509.SignatureAlgorithm
	}{
		{"no signer", nil, x509.ECDSAWithSHA256},
		{"nil ECDSA key", (*ecdsa.PrivateKey)(nil), x509.ECDSAWithSHA256},
		{"nil RSA key", (*rsa.PrivateKey)(nil), x509.SHA256WithRSA},
		{"nil Ed25519 key", ed25519.PrivateKey(nil), x509.PureEd25519},
	} {
		t.Run(tc.name, func(t *testing.T) {
			attrs := &types.KeyAttributes{SignatureAlgorithm: tc.sigAlgo}
			for entry, sign := range map[string]func() (string, error){
				"SignWithSigner": func() (string, error) {
					return NewSigner().SignWithSigner(tc.signer, jwt.MapClaims{"sub": "alice"}, attrs)
				},
				"SignWithSignerAndKID": func() (string, error) {
					return NewSigner().SignWithSignerAndKID(tc.signer, jwt.MapClaims{"sub": "alice"}, attrs, "kid")
				},
			} {
				require.NotPanics(t, func() {
					signed, err := sign()
					require.ErrorIs(t, err, ErrInvalidKey, entry)
					assert.Empty(t, signed, entry)
				}, entry)
			}
		})
	}
}

// TestSignWithSigner_KeyDoesNotFit pins that a key of another family, curve or
// size than the algorithm asks for, or with a part missing, is refused and never
// asked to sign.
func TestSignWithSigner_KeyDoesNotFit(t *testing.T) {
	p256, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	p384, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	require.NoError(t, err)
	edPub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)
	// Of the modulus only the length is read, so no small key is generated: FIPS mode
	// refuses to make one.
	rsaPub := func(bits uint) *rsa.PublicKey {
		n := new(big.Int).Lsh(big.NewInt(1), bits-1)
		return &rsa.PublicKey{N: n.SetBit(n, 0, 1), E: 65537}
	}
	// p256With returns a P-256 key with only the coordinates of the JSON object.
	p256With := func(coordinates string) *ecdsa.PublicKey {
		key := &ecdsa.PublicKey{Curve: elliptic.P256()}
		require.NoError(t, json.Unmarshal([]byte(coordinates), key))
		return key
	}

	type refusal struct {
		name    string
		pub     crypto.PublicKey
		sigAlgo x509.SignatureAlgorithm
	}
	cases := []refusal{
		{"P-256 with RS256", p256.Public(), x509.SHA256WithRSA},
		{"P-256 with PS256", p256.Public(), x509.SHA256WithRSAPSS},
		{"P-256 with ES384", p256.Public(), x509.ECDSAWithSHA384},
		{"P-384 with ES256", p384.Public(), x509.ECDSAWithSHA256},
		{"P-256 with EdDSA", p256.Public(), x509.PureEd25519},
		{"RSA with ES256", rsaPub(2048), x509.ECDSAWithSHA256},
		{"RSA with EdDSA", rsaPub(2048), x509.PureEd25519},
		{"Ed25519 with RS256", edPub, x509.SHA256WithRSA},
		{"Ed25519 with ES256", edPub, x509.ECDSAWithSHA256},
		{"no public key", nil, x509.SHA256WithRSA},
		{"RSA without a modulus", &rsa.PublicKey{}, x509.SHA256WithRSA},
		{"RSA without an exponent with RS256", &rsa.PublicKey{N: rsaPub(2048).N}, x509.SHA256WithRSA},
		{"RSA without an exponent with PS256", &rsa.PublicKey{N: rsaPub(2048).N}, x509.SHA256WithRSAPSS},
		{"P-256 without a point", &ecdsa.PublicKey{Curve: elliptic.P256()}, x509.ECDSAWithSHA256},
		{"P-256 without X", p256With(`{"Y": 1}`), x509.ECDSAWithSHA256},
		{"P-256 without Y", p256With(`{"X": 1}`), x509.ECDSAWithSHA256},
		{"P-256 at infinity", p256With(`{"X": 0, "Y": 0}`), x509.ECDSAWithSHA256},
		{"P-256 off the curve", p256With(`{"X": 1, "Y": 1}`), x509.ECDSAWithSHA256},
		{"empty Ed25519", ed25519.PublicKey{}, x509.PureEd25519},
		{"short Ed25519", edPub[:ed25519.PublicKeySize-1], x509.PureEd25519},
		{"long Ed25519", append(edPub[:len(edPub):len(edPub)], 0), x509.PureEd25519},
	}
	for _, sigAlgo := range []x509.SignatureAlgorithm{
		x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
		x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
	} {
		cases = append(cases, refusal{"2047 bits with " + sigAlgo.String(), rsaPub(2047), sigAlgo})
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			handle := &publicOnlySigner{pub: tc.pub}
			attrs := &types.KeyAttributes{SignatureAlgorithm: tc.sigAlgo}
			signed, err := NewSigner().SignWithSigner(handle, jwt.MapClaims{"sub": "alice"}, attrs)
			require.ErrorIs(t, err, ErrInvalidKey)
			assert.Empty(t, signed)
			signed, err = NewSigner().SignWithSignerAndKID(handle, jwt.MapClaims{"sub": "alice"}, attrs, "kid")
			require.ErrorIs(t, err, ErrInvalidKey)
			assert.Empty(t, signed)
			assert.Zero(t, handle.calls, "the handle is not asked to sign")
		})
	}
}
