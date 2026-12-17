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

package types

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// ========================================================================
// Test ECCAttributes MarshalJSON/UnmarshalJSON
// ========================================================================

func TestECCAttributes_MarshalJSON_AllCurves(t *testing.T) {
	testCases := []struct {
		name     string
		curve    elliptic.Curve
		expected string
	}{
		{"P-224", elliptic.P224(), `{"curve":"P-224"}`},
		{"P-256", elliptic.P256(), `{"curve":"P-256"}`},
		{"P-384", elliptic.P384(), `{"curve":"P-384"}`},
		{"P-521", elliptic.P521(), `{"curve":"P-521"}`},
		{"nil curve", nil, `{"curve":""}`},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			attrs := &ECCAttributes{Curve: tc.curve}
			data, err := json.Marshal(attrs)
			require.NoError(t, err)
			assert.JSONEq(t, tc.expected, string(data))
		})
	}
}

func TestECCAttributes_UnmarshalJSON_AllCurves(t *testing.T) {
	testCases := []struct {
		name      string
		json      string
		expected  elliptic.Curve
		expectErr bool
	}{
		{"P-224", `{"curve":"P-224"}`, elliptic.P224(), false},
		{"P-256", `{"curve":"P-256"}`, elliptic.P256(), false},
		{"P-384", `{"curve":"P-384"}`, elliptic.P384(), false},
		{"P-521", `{"curve":"P-521"}`, elliptic.P521(), false},
		{"empty curve", `{"curve":""}`, nil, false},
		{"unsupported curve", `{"curve":"P-999"}`, nil, true},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			var attrs ECCAttributes
			err := json.Unmarshal([]byte(tc.json), &attrs)
			if tc.expectErr {
				assert.Error(t, err)
			} else {
				require.NoError(t, err)
				if tc.expected == nil {
					assert.Nil(t, attrs.Curve)
				} else {
					assert.Equal(t, tc.expected.Params().Name, attrs.Curve.Params().Name)
				}
			}
		})
	}
}

func TestECCAttributes_UnmarshalJSON_InvalidJSON(t *testing.T) {
	var attrs ECCAttributes
	err := json.Unmarshal([]byte("not valid json"), &attrs)
	assert.Error(t, err)
}

// ========================================================================
// Test ParseSignatureAlgorithm
// ========================================================================

func TestParseSignatureAlgorithm_AllAlgorithms(t *testing.T) {
	testCases := []struct {
		input    string
		expected x509.SignatureAlgorithm
	}{
		{"SHA256-RSA", x509.SHA256WithRSA},
		{"sha256withrsa", x509.SHA256WithRSA},
		{"SHA384-RSA", x509.SHA384WithRSA},
		{"SHA384WITHRSA", x509.SHA384WithRSA},
		{"SHA512-RSA", x509.SHA512WithRSA},
		{"SHA512WITHRSA", x509.SHA512WithRSA},
		{"SHA256-RSA-PSS", x509.SHA256WithRSAPSS},
		{"SHA256-RSAPSS", x509.SHA256WithRSAPSS},
		{"SHA256WITHRSAPSS", x509.SHA256WithRSAPSS},
		{"SHA384-RSA-PSS", x509.SHA384WithRSAPSS},
		{"SHA384-RSAPSS", x509.SHA384WithRSAPSS},
		{"SHA384WITHRSAPSS", x509.SHA384WithRSAPSS},
		{"SHA512-RSA-PSS", x509.SHA512WithRSAPSS},
		{"SHA512-RSAPSS", x509.SHA512WithRSAPSS},
		{"SHA512WITHRSAPSS", x509.SHA512WithRSAPSS},
		{"ECDSA-SHA256", x509.ECDSAWithSHA256},
		{"ECDSAWITHSHA256", x509.ECDSAWithSHA256},
		{"ECDSA-SHA384", x509.ECDSAWithSHA384},
		{"ECDSAWITHSHA384", x509.ECDSAWithSHA384},
		{"ECDSA-SHA512", x509.ECDSAWithSHA512},
		{"ECDSAWITHSHA512", x509.ECDSAWithSHA512},
		{"ED25519", x509.PureEd25519},
		{"PUREED25519", x509.PureEd25519},
	}

	for _, tc := range testCases {
		t.Run(tc.input, func(t *testing.T) {
			result, err := ParseSignatureAlgorithm(tc.input)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestParseSignatureAlgorithm_Unknown(t *testing.T) {
	result, err := ParseSignatureAlgorithm("UNKNOWN-ALGO")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrUnknownSignatureAlgorithm)
	assert.Equal(t, x509.UnknownSignatureAlgorithm, result)
}

func TestParseSignatureAlgorithm_WhitespaceHandling(t *testing.T) {
	result, err := ParseSignatureAlgorithm("  ED25519  ")
	require.NoError(t, err)
	assert.Equal(t, x509.PureEd25519, result)
}

// ========================================================================
// Test PublicKeyToString
// ========================================================================

func TestPublicKeyToString_RSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	result := PublicKeyToString(&key.PublicKey)
	assert.Equal(t, "RSA 2048 bits", result)
}

func TestPublicKeyToString_ECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	result := PublicKeyToString(&key.PublicKey)
	assert.Equal(t, "ECDSA P-256", result)
}

func TestPublicKeyToString_Ed25519(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	result := PublicKeyToString(pub)
	assert.Equal(t, "Ed25519", result)
}

func TestPublicKeyToString_Nil(t *testing.T) {
	result := PublicKeyToString(nil)
	assert.Equal(t, "<nil>", result)
}

func TestPublicKeyToString_UnknownType(t *testing.T) {
	// Use a type that's not RSA/ECDSA/Ed25519
	type unknownKey struct{}
	result := PublicKeyToString(unknownKey{})
	assert.Contains(t, result, "unknownKey")
}

// ========================================================================
// Test SimpleVerifier
// ========================================================================

func TestNewVerifier_NilOpts(t *testing.T) {
	v := NewVerifier(nil)
	assert.NotNil(t, v)
}

func TestNewVerifier_WithOpts(t *testing.T) {
	opts := &VerifyOpts{Hash: crypto.SHA256}
	v := NewVerifier(opts)
	assert.NotNil(t, v)
}

func TestSimpleVerifier_Verify_RSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	message := []byte("test message")
	h := crypto.SHA256.New()
	h.Write(message)
	digest := h.Sum(nil)

	signature, err := rsa.SignPKCS1v15(rand.Reader, key, crypto.SHA256, digest)
	require.NoError(t, err)

	opts := &VerifyOpts{Hash: crypto.SHA256}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, signature)
	assert.NoError(t, err)
}

func TestSimpleVerifier_Verify_RSA_InvalidSignature(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	digest := []byte("some digest content that is 32 bytes")[:32]

	opts := &VerifyOpts{Hash: crypto.SHA256}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, []byte("invalid signature"))
	assert.Error(t, err)
}

func TestSimpleVerifier_Verify_RSAPSS(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	message := []byte("test message")
	h := crypto.SHA256.New()
	h.Write(message)
	digest := h.Sum(nil)

	pssOpts := &rsa.PSSOptions{SaltLength: rsa.PSSSaltLengthEqualsHash, Hash: crypto.SHA256}
	signature, err := rsa.SignPSS(rand.Reader, key, crypto.SHA256, digest, pssOpts)
	require.NoError(t, err)

	opts := &VerifyOpts{
		Hash:       crypto.SHA256,
		PSSOptions: pssOpts,
	}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, signature)
	assert.NoError(t, err)
}

func TestSimpleVerifier_Verify_ECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	message := []byte("test message")
	h := crypto.SHA256.New()
	h.Write(message)
	digest := h.Sum(nil)

	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	require.NoError(t, err)

	opts := &VerifyOpts{Hash: crypto.SHA256}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, signature)
	assert.NoError(t, err)
}

func TestSimpleVerifier_Verify_ECDSA_InvalidSignature(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	opts := &VerifyOpts{Hash: crypto.SHA256}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, []byte("digest"), []byte("invalid"))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "ECDSA signature verification failed")
}

func TestSimpleVerifier_Verify_Ed25519(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	message := []byte("test message")
	signature := ed25519.Sign(priv, message)

	opts := &VerifyOpts{}
	v := NewVerifier(opts)
	err = v.Verify(pub, message, signature)
	assert.NoError(t, err)
}

func TestSimpleVerifier_Verify_Ed25519_InvalidSignature(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	opts := &VerifyOpts{}
	v := NewVerifier(opts)
	err = v.Verify(pub, []byte("message"), make([]byte, 64))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "Ed25519 signature verification failed")
}

func TestSimpleVerifier_Verify_NilKey(t *testing.T) {
	v := NewVerifier(nil)
	err := v.Verify(nil, []byte("digest"), []byte("sig"))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "public key is nil")
}

func TestSimpleVerifier_Verify_UnsupportedKeyType(t *testing.T) {
	type unsupportedKey struct{}
	v := NewVerifier(nil)
	err := v.Verify(unsupportedKey{}, []byte("digest"), []byte("sig"))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported public key type")
}

// ========================================================================
// Test SimpleVerifier IntegrityCheck
// ========================================================================

// stubChecksumProvider is a minimal ChecksumProvider for IntegrityCheck
// tests: it returns a fixed checksum, or a fixed error when getErr is set.
type stubChecksumProvider struct {
	checksum []byte
	getErr   error
}

func (s *stubChecksumProvider) Checksum(opts *VerifyOpts) ([]byte, error) {
	if s.getErr != nil {
		return nil, s.getErr
	}
	return s.checksum, nil
}

// TestSimpleVerifier_Verify_IntegrityCheck_UntamperedPasses verifies that a
// valid signature over a digest matching the persisted checksum passes both
// the cryptographic check and the integrity check.
func TestSimpleVerifier_Verify_IntegrityCheck_UntamperedPasses(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	h := crypto.SHA256.New()
	h.Write([]byte("blob contents"))
	digest := h.Sum(nil)

	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	require.NoError(t, err)

	opts := &VerifyOpts{
		Hash:             crypto.SHA256,
		BlobCN:           "my-blob",
		IntegrityCheck:   true,
		ChecksumProvider: &stubChecksumProvider{checksum: digest},
	}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, signature)
	assert.NoError(t, err)
}

// TestSimpleVerifier_Verify_IntegrityCheck_TamperedBlobFails verifies that a
// digest which cryptographically verifies (signed by the same key) but does
// not match the checksum recorded at sign time is rejected: the signature
// alone is not enough when IntegrityCheck is set.
func TestSimpleVerifier_Verify_IntegrityCheck_TamperedBlobFails(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	originalDigest := crypto.SHA256.New()
	originalDigest.Write([]byte("original blob"))
	recordedChecksum := originalDigest.Sum(nil)

	tamperedDigest := crypto.SHA256.New()
	tamperedDigest.Write([]byte("tampered blob"))
	digest := tamperedDigest.Sum(nil)

	// The attacker resigns the tampered digest with the same key, so the
	// cryptographic signature check alone would pass.
	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	require.NoError(t, err)

	opts := &VerifyOpts{
		Hash:             crypto.SHA256,
		BlobCN:           "my-blob",
		IntegrityCheck:   true,
		ChecksumProvider: &stubChecksumProvider{checksum: recordedChecksum},
	}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, signature)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrIntegrityCheckFailed)
}

// TestSimpleVerifier_Verify_IntegrityCheckUnset_UnchangedBehavior verifies
// that leaving IntegrityCheck unset performs only the cryptographic check,
// exactly as before this field existed -- even when the digest does not
// match what a ChecksumProvider would report.
func TestSimpleVerifier_Verify_IntegrityCheckUnset_UnchangedBehavior(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	h := crypto.SHA256.New()
	h.Write([]byte("blob contents"))
	digest := h.Sum(nil)

	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	require.NoError(t, err)

	opts := &VerifyOpts{
		Hash: crypto.SHA256,
		// BlobCN and ChecksumProvider deliberately left unset: IntegrityCheck
		// is false, so verifyIntegrity must never run.
	}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, signature)
	assert.NoError(t, err)
}

// TestSimpleVerifier_Verify_IntegrityCheck_StoreReadFailureIsTypedError
// verifies that a ChecksumProvider failure (e.g. a store read error) surfaces
// as the provider's own typed error rather than a silent pass.
func TestSimpleVerifier_Verify_IntegrityCheck_StoreReadFailureIsTypedError(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	h := crypto.SHA256.New()
	h.Write([]byte("blob contents"))
	digest := h.Sum(nil)

	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	require.NoError(t, err)

	storeErr := errors.New("store: read failure")

	opts := &VerifyOpts{
		Hash:             crypto.SHA256,
		BlobCN:           "my-blob",
		IntegrityCheck:   true,
		ChecksumProvider: &stubChecksumProvider{getErr: storeErr},
	}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, signature)
	require.Error(t, err)
	assert.Same(t, storeErr, err)
}

// TestSimpleVerifier_Verify_IntegrityCheck_MissingBlobCN verifies that
// IntegrityCheck without a BlobCN is refused with a typed error rather than
// silently skipping the check.
func TestSimpleVerifier_Verify_IntegrityCheck_MissingBlobCN(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	h := crypto.SHA256.New()
	h.Write([]byte("blob contents"))
	digest := h.Sum(nil)

	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	require.NoError(t, err)

	opts := &VerifyOpts{
		Hash:             crypto.SHA256,
		IntegrityCheck:   true,
		ChecksumProvider: &stubChecksumProvider{checksum: digest},
	}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, signature)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrBlobCNRequired)
}

// TestSimpleVerifier_Verify_IntegrityCheck_MissingChecksumProvider verifies
// that IntegrityCheck without a ChecksumProvider is refused with a typed
// error rather than silently skipping the check.
func TestSimpleVerifier_Verify_IntegrityCheck_MissingChecksumProvider(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	h := crypto.SHA256.New()
	h.Write([]byte("blob contents"))
	digest := h.Sum(nil)

	signature, err := ecdsa.SignASN1(rand.Reader, key, digest)
	require.NoError(t, err)

	opts := &VerifyOpts{
		Hash:           crypto.SHA256,
		BlobCN:         "my-blob",
		IntegrityCheck: true,
	}
	v := NewVerifier(opts)
	err = v.Verify(&key.PublicKey, digest, signature)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrChecksumProviderRequired)
}

// ========================================================================
// Test KeyAttributesFromConfig
// ========================================================================

func TestKeyAttributesFromConfig_RSA(t *testing.T) {
	config := &KeyConfig{
		CN:                 "test-key",
		KeyAlgorithm:       AlgorithmRSA,
		Hash:               HashSHA256,
		RSAConfig:          &RSAConfig{KeySize: 4096},
		SignatureAlgorithm: SigSHA256WithRSA,
		StoreType:          StoreType("PKCS8"),
		KeyType:            KeyTypeStringTLS,
	}

	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.Equal(t, "test-key", attrs.CN)
	assert.Equal(t, x509.RSA, attrs.KeyAlgorithm)
	assert.Equal(t, crypto.SHA256, attrs.Hash)
	assert.NotNil(t, attrs.RSAAttributes)
	assert.Equal(t, 4096, attrs.RSAAttributes.KeySize)
}

func TestKeyAttributesFromConfig_RSADefaultKeySize(t *testing.T) {
	config := &KeyConfig{
		CN:           "test-key",
		KeyAlgorithm: AlgorithmRSA,
	}

	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.NotNil(t, attrs.RSAAttributes)
	assert.Equal(t, 2048, attrs.RSAAttributes.KeySize)
}

func TestKeyAttributesFromConfig_ECDSA(t *testing.T) {
	config := &KeyConfig{
		CN:           "test-key",
		KeyAlgorithm: AlgorithmECDSA,
		ECCConfig:    &ECCConfig{Curve: CurveP384},
	}

	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.Equal(t, x509.ECDSA, attrs.KeyAlgorithm)
	assert.NotNil(t, attrs.ECCAttributes)
	assert.Equal(t, elliptic.P384().Params().Name, attrs.ECCAttributes.Curve.Params().Name)
}

func TestKeyAttributesFromConfig_ECDSADefaultCurve(t *testing.T) {
	config := &KeyConfig{
		CN:           "test-key",
		KeyAlgorithm: AlgorithmECDSA,
	}

	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.NotNil(t, attrs.ECCAttributes)
	assert.Equal(t, elliptic.P256().Params().Name, attrs.ECCAttributes.Curve.Params().Name)
}

func TestKeyAttributesFromConfig_NilConfig(t *testing.T) {
	_, err := KeyAttributesFromConfig(t.Context(), nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "config is nil")
}

func TestKeyAttributesFromConfig_InvalidAlgorithm(t *testing.T) {
	config := &KeyConfig{
		KeyAlgorithm: "INVALID",
	}

	_, err := KeyAttributesFromConfig(t.Context(), config)
	assert.Error(t, err)
}

func TestKeyAttributesFromConfig_InvalidSignatureAlgorithm(t *testing.T) {
	config := &KeyConfig{
		KeyAlgorithm:       AlgorithmRSA,
		SignatureAlgorithm: "INVALID-SIG-ALGO",
	}

	// Should not fail, just use UnknownSignatureAlgorithm
	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.Equal(t, x509.UnknownSignatureAlgorithm, attrs.SignatureAlgorithm)
}

func TestKeyAttributesFromConfig_CustomBackendName(t *testing.T) {
	// Custom backend names should be preserved to allow xkms facade
	// to route operations to custom registered backends
	config := &KeyConfig{
		CN:           "test-key",
		KeyAlgorithm: AlgorithmECDSA,
		StoreType:    "pkcs8-ca2", // Custom backend name
	}

	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.Equal(t, StoreType("pkcs8-ca2"), attrs.StoreType)
}

func TestKeyAttributesFromConfig_EmptyStoreTypeDefaultsToSoftware(t *testing.T) {
	config := &KeyConfig{
		CN:           "test-key",
		KeyAlgorithm: AlgorithmECDSA,
		StoreType:    "", // Empty should default to software
	}

	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.Equal(t, StoreSoftware, attrs.StoreType)
}

func TestKeyAttributesFromConfig_StandardStoreType(t *testing.T) {
	config := &KeyConfig{
		CN:           "test-key",
		KeyAlgorithm: AlgorithmECDSA,
		StoreType:    StoreSoftware,
	}

	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.Equal(t, StoreSoftware, attrs.StoreType)
}


// TestKeyAttributesFromConfig_TPMPersistentHandle: a TPM key may name an
// owner-hierarchy persistent handle, carried to its TPM attributes; a handle
// outside that range, or one on a key that is not in the TPM, is refused.
func TestKeyAttributesFromConfig_TPMPersistentHandle(t *testing.T) {
	config := &KeyConfig{CN: "root", KeyAlgorithm: AlgorithmECDSA, StoreType: StoreTPM2, TPMPersistentHandle: 0x81000100}
	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	require.NotNil(t, attrs.TPMAttributes)
	assert.Equal(t, uint32(0x81000100), uint32(attrs.TPMAttributes.PersistentHandle))

	config.TPMPersistentHandle = 0
	attrs, err = KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.Nil(t, attrs.TPMAttributes, "no handle: no TPM attributes")

	for _, handle := range []uint32{0x80000001, 0x81800000, 0x80FFFFFF} {
		config.TPMPersistentHandle = handle
		_, err := KeyAttributesFromConfig(t.Context(), config)
		require.ErrorIs(t, err, ErrInvalidTPMPersistentHandle, "handle %#x", handle)
	}

	software := &KeyConfig{CN: "root", KeyAlgorithm: AlgorithmECDSA, StoreType: StoreSoftware, TPMPersistentHandle: 0x81000100}
	_, err = KeyAttributesFromConfig(t.Context(), software)
	require.ErrorIs(t, err, ErrInvalidTPMPersistentHandle)
}

// ========================================================================
// Test EncodePubKeyPEM
// ========================================================================

func TestEncodePubKeyPEM_RSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	pem, err := EncodePubKeyPEM(&key.PublicKey)
	require.NoError(t, err)
	assert.Contains(t, string(pem), "-----BEGIN PUBLIC KEY-----")
	assert.Contains(t, string(pem), "-----END PUBLIC KEY-----")
}

func TestEncodePubKeyPEM_ECDSA(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	pem, err := EncodePubKeyPEM(&key.PublicKey)
	require.NoError(t, err)
	assert.Contains(t, string(pem), "-----BEGIN PUBLIC KEY-----")
}

func TestEncodePubKeyPEM_Ed25519(t *testing.T) {
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	pem, err := EncodePubKeyPEM(pub)
	require.NoError(t, err)
	assert.Contains(t, string(pem), "-----BEGIN PUBLIC KEY-----")
}

// ========================================================================
// Test KeySerializer
// ========================================================================

func TestNewKeySerializer_JSON(t *testing.T) {
	s, err := NewKeySerializer(SerializerJSON)
	require.NoError(t, err)
	assert.NotNil(t, s)
	assert.Equal(t, SerializerJSON, s.Type())
}

func TestNewKeySerializer_YAML(t *testing.T) {
	s, err := NewKeySerializer(SerializerYAML)
	require.NoError(t, err)
	assert.NotNil(t, s)
}

func TestNewKeySerializer_UnsupportedType(t *testing.T) {
	_, err := NewKeySerializer(SerializerType(999))
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported serializer type")
}

// ========================================================================
// Test KeyMap
// ========================================================================

func TestParseKeyMap_ValidJSON(t *testing.T) {
	data := `{"kty":"RSA","n":"test","e":"AQAB"}`
	km, err := ParseKeyMap(data)
	require.NoError(t, err)
	assert.Equal(t, "RSA", km["kty"])
}

func TestParseKeyMap_InvalidJSON(t *testing.T) {
	_, err := ParseKeyMap("not valid json")
	assert.Error(t, err)
}

func TestKeyMap_JOSESignatureAlgorithm_RSA(t *testing.T) {
	km := KeyMap{"kty": "RSA"}
	algo, err := km.JOSESignatureAlgorithm()
	require.NoError(t, err)
	assert.Equal(t, "RS256", algo)
}

func TestKeyMap_JOSESignatureAlgorithm_EC_P256(t *testing.T) {
	km := KeyMap{"kty": "EC", "crv": "P-256"}
	algo, err := km.JOSESignatureAlgorithm()
	require.NoError(t, err)
	assert.Equal(t, "ES256", algo)
}

func TestKeyMap_JOSESignatureAlgorithm_EC_P384(t *testing.T) {
	km := KeyMap{"kty": "EC", "crv": "P-384"}
	algo, err := km.JOSESignatureAlgorithm()
	require.NoError(t, err)
	assert.Equal(t, "ES384", algo)
}

func TestKeyMap_JOSESignatureAlgorithm_EC_P521(t *testing.T) {
	km := KeyMap{"kty": "EC", "crv": "P-521"}
	algo, err := km.JOSESignatureAlgorithm()
	require.NoError(t, err)
	assert.Equal(t, "ES512", algo)
}

func TestKeyMap_JOSESignatureAlgorithm_EC_Default(t *testing.T) {
	km := KeyMap{"kty": "EC"} // No curve specified
	algo, err := km.JOSESignatureAlgorithm()
	require.NoError(t, err)
	assert.Equal(t, "ES256", algo)
}

func TestKeyMap_JOSESignatureAlgorithm_OKP(t *testing.T) {
	km := KeyMap{"kty": "OKP"}
	algo, err := km.JOSESignatureAlgorithm()
	require.NoError(t, err)
	assert.Equal(t, "EdDSA", algo)
}

func TestKeyMap_JOSESignatureAlgorithm_MissingKty(t *testing.T) {
	km := KeyMap{}
	_, err := km.JOSESignatureAlgorithm()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "missing or invalid kty field")
}

func TestKeyMap_JOSESignatureAlgorithm_UnsupportedKty(t *testing.T) {
	km := KeyMap{"kty": "UNKNOWN"}
	_, err := km.JOSESignatureAlgorithm()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported key type")
}

func TestKeyMap_Equal_Same(t *testing.T) {
	km1 := KeyMap{"kty": "RSA", "n": "test"}
	km2 := KeyMap{"kty": "RSA", "n": "test"}
	assert.True(t, km1.Equal(km2))
}

func TestKeyMap_Equal_DifferentLength(t *testing.T) {
	km1 := KeyMap{"kty": "RSA"}
	km2 := KeyMap{"kty": "RSA", "n": "test"}
	assert.False(t, km1.Equal(km2))
}

func TestKeyMap_Equal_DifferentValues(t *testing.T) {
	km1 := KeyMap{"kty": "RSA"}
	km2 := KeyMap{"kty": "EC"}
	assert.False(t, km1.Equal(km2))
}

func TestKeyMap_Equal_MissingKey(t *testing.T) {
	km1 := KeyMap{"kty": "RSA"}
	km2 := KeyMap{"n": "test"}
	assert.False(t, km1.Equal(km2))
}

// ========================================================================
// Test Deserialize
// ========================================================================

func TestDeserialize_InvalidData(t *testing.T) {
	_, err := Deserialize("not valid json")
	assert.Error(t, err)
}

// ========================================================================
// Test PublicKeyID
// ========================================================================

func TestPublicKeyID_RSA(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	id := PublicKeyID(&key.PublicKey, SerializerJSON)
	assert.NotEqual(t, uint64(0), id)
}

func TestPublicKeyID_InvalidSerializer(t *testing.T) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	id := PublicKeyID(&key.PublicKey, SerializerType(999))
	assert.Equal(t, uint64(0), id)
}

// ========================================================================
// Test Capabilities.SupportsSealing
// ========================================================================

func TestCapabilities_SupportsSealing(t *testing.T) {
	caps := Capabilities{Sealing: true}
	assert.True(t, caps.SupportsSealing())

	caps = Capabilities{Sealing: false}
	assert.False(t, caps.SupportsSealing())
}

// ========================================================================
// Test CurveName
// ========================================================================

func TestCurveName_AllCurves(t *testing.T) {
	testCases := []struct {
		curve    elliptic.Curve
		expected string
	}{
		{elliptic.P224(), "P-224"},
		{elliptic.P256(), "P-256"},
		{elliptic.P384(), "P-384"},
		{elliptic.P521(), "P-521"},
	}

	for _, tc := range testCases {
		t.Run(tc.expected, func(t *testing.T) {
			result := CurveName(tc.curve)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestCurveName_NilCurve(t *testing.T) {
	result := CurveName(nil)
	assert.Empty(t, result)
}

// ========================================================================
// Test ParseHashFromSignatureAlgorithm
// ========================================================================

func TestParseHashFromSignatureAlgorithm_AllAlgorithms(t *testing.T) {
	testCases := []struct {
		algo     x509.SignatureAlgorithm
		expected crypto.Hash
	}{
		{x509.SHA256WithRSA, crypto.SHA256},
		{x509.SHA384WithRSA, crypto.SHA384},
		{x509.SHA512WithRSA, crypto.SHA512},
		{x509.SHA256WithRSAPSS, crypto.SHA256},
		{x509.SHA384WithRSAPSS, crypto.SHA384},
		{x509.SHA512WithRSAPSS, crypto.SHA512},
		{x509.ECDSAWithSHA256, crypto.SHA256},
		{x509.ECDSAWithSHA384, crypto.SHA384},
		{x509.ECDSAWithSHA512, crypto.SHA512},
	}

	for _, tc := range testCases {
		t.Run(tc.algo.String(), func(t *testing.T) {
			algo := tc.algo
			result, err := ParseHashFromSignatureAlgorithm(&algo)
			require.NoError(t, err)
			assert.Equal(t, tc.expected, result)
		})
	}
}

func TestParseHashFromSignatureAlgorithm_NilAlgo(t *testing.T) {
	_, err := ParseHashFromSignatureAlgorithm(nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "signature algorithm is nil")
}

func TestParseHashFromSignatureAlgorithm_UnknownAlgo(t *testing.T) {
	algo := x509.UnknownSignatureAlgorithm
	_, err := ParseHashFromSignatureAlgorithm(&algo)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unknown signature algorithm")
}

// ========================================================================
// Test ClearPassword
// ========================================================================

func TestClearPassword_Clear(t *testing.T) {
	// Create a password with some data
	password := []byte("secret-password")
	clearPwd, err := NewPassword(password)
	require.NoError(t, err)

	// Verify the password was stored
	bytes := clearPwd.Bytes()
	assert.Equal(t, password, bytes)

	// Clear the password
	clearPwd.Clear()

	// Verify the password memory was overwritten with zeros
	bytes = clearPwd.Bytes()
	for _, b := range bytes {
		assert.Equal(t, byte(0), b)
	}
}

// TestClearPassword_StringNeverReturnsTheSecret is the #1401 regression: a
// Password formatted with %v, %s or String must not yield its plaintext.
func TestClearPassword_StringNeverReturnsTheSecret(t *testing.T) {
	pwd, err := NewPassword([]byte("hunter2"))
	require.NoError(t, err)
	defer pwd.Clear()

	assert.Equal(t, PasswordRedacted, pwd.String())
	assert.NotContains(t, fmt.Sprintf("%v|%s|%+v", pwd, pwd, pwd), "hunter2")
	assert.Equal(t, []byte("hunter2"), pwd.Bytes(), "the secret is still reachable through Bytes")
}

func TestClearPassword_WithBytesLendsTheSecret(t *testing.T) {
	pwd, err := NewPassword([]byte("hunter2"))
	require.NoError(t, err)
	defer pwd.Clear()

	var seen string
	require.NoError(t, pwd.WithBytes(func(b []byte) error {
		seen = string(b)
		return nil
	}))
	assert.Equal(t, "hunter2", seen)

	want := errors.New("callback failed")
	assert.ErrorIs(t, pwd.WithBytes(func([]byte) error { return want }), want)
}

func TestClearPassword_WithBytesEmptyLendsNil(t *testing.T) {
	pwd, err := NewPassword(nil)
	require.NoError(t, err)

	called := false
	require.NoError(t, pwd.WithBytes(func(b []byte) error {
		called = true
		assert.Nil(t, b)
		return nil
	}))
	assert.True(t, called)
}

func TestClearPassword_StringAndBytesAreIndependentCopies(t *testing.T) {
	pwd, err := NewPassword([]byte("hunter2"))
	require.NoError(t, err)
	defer pwd.Clear()

	// Wiping a returned copy must not touch the enclaved original.
	first := pwd.Bytes()
	for i := range first {
		first[i] = 0
	}
	assert.Equal(t, []byte("hunter2"), pwd.Bytes())
}

func TestClearPassword_AfterClearYieldsNothing(t *testing.T) {
	pwd, err := NewPasswordFromString("hunter2")
	require.NoError(t, err)
	pwd.Clear()

	assert.Equal(t, PasswordRedacted, pwd.String())
	assert.Nil(t, pwd.Bytes())
}

func TestNewPassword_DoesNotWipeTheCallersSlice(t *testing.T) {
	in := []byte("hunter2")
	pwd, err := NewPassword(in)
	require.NoError(t, err)
	defer pwd.Clear()
	assert.Equal(t, []byte("hunter2"), in)
}

func TestClearPassword_ClearEmpty(t *testing.T) {
	// Test clearing an empty password
	clearPwd, err := NewPassword([]byte{})
	require.NoError(t, err)
	clearPwd.Clear() // Should not panic
	bytes := clearPwd.Bytes()
	assert.Empty(t, bytes)
}

// ========================================================================
// Test ParseStoreType edge cases
// ========================================================================

func TestParseStoreType_UnknownType(t *testing.T) {
	// Test with an unknown store type string
	result := ParseStoreType("unknown-type")
	assert.Equal(t, StoreUnknown, result)
}

// ========================================================================
// Test Digest edge cases
// ========================================================================

func TestDigest_UnsupportedHashType(t *testing.T) {
	// Create test data
	data := []byte("test data")

	// Test with an unavailable hash type (crypto.Hash(0) is never available)
	hash, err := Digest(crypto.Hash(0), data)
	assert.Error(t, err)
	assert.Nil(t, hash)
	assert.Contains(t, err.Error(), "hash function not available")
}

// ========================================================================
// Test EncodePubKeyPEM edge cases
// ========================================================================

func TestEncodePubKeyPEM_UnsupportedKeyType(t *testing.T) {
	// Test with a nil key
	_, err := EncodePubKeyPEM(nil)
	assert.Error(t, err)
}

// ========================================================================
// Test Deserialize edge cases
// ========================================================================

func TestDeserialize_InvalidJSON(t *testing.T) {
	// Test with invalid JSON
	key, err := Deserialize("not valid json")
	assert.Error(t, err)
	assert.Nil(t, key)
}

// ========================================================================
// Test KeyAttributesFromConfig password wiring
// ========================================================================

// TestKeyAttributesFromConfig_PasswordWired verifies that a non-empty
// KeyConfig.Password is propagated to KeyAttributes.Password so that the
// pkcs8 backend receives the password and writes encrypted-at-rest PKCS#8.
func TestKeyAttributesFromConfig_PasswordWired(t *testing.T) {
	config := &KeyConfig{
		CN:           "test-ca",
		KeyAlgorithm: AlgorithmECDSA,
		Hash:         HashSHA256,
		StoreType:    StoreSoftware,
		ECCConfig:    &ECCConfig{Curve: CurveP256},
		Password:     &SecretValue{Raw: "at-rest-passphrase"},
	}

	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.NotNil(t, attrs.Password, "Password must not be nil when KeyConfig.Password is set")
	assert.Equal(t, "at-rest-passphrase", string(attrs.Password.Bytes()))
}

// TestKeyAttributesFromConfig_EmptyPasswordLeavesNil verifies that an empty
// KeyConfig.Password leaves attrs.Password nil, allowing the pkcs8 backend's
// AllowPlaintextKeys policy to enforce the fail-closed default.
func TestKeyAttributesFromConfig_EmptyPasswordLeavesNil(t *testing.T) {
	config := &KeyConfig{
		CN:           "test-ca",
		KeyAlgorithm: AlgorithmECDSA,
		Hash:         HashSHA256,
		StoreType:    StoreSoftware,
		ECCConfig:    &ECCConfig{Curve: CurveP256},
		// Password left zero-valued — must NOT create a Password object
	}

	attrs, err := KeyAttributesFromConfig(t.Context(), config)
	require.NoError(t, err)
	assert.Nil(t, attrs.Password, "Password must be nil when KeyConfig.Password is empty")
}
