//go:build codec_json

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

package handlers

import (
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockEABDAO is a mock implementation of GenericDAO[*entities.ExternalAccountBinding].
type mockEABDAO struct {
	bindings map[string]*entities.ExternalAccountBinding
	err      error
}

func newMockEABDAO() *mockEABDAO {
	return &mockEABDAO{
		bindings: make(map[string]*entities.ExternalAccountBinding),
	}
}

func (m *mockEABDAO) Save(_ context.Context, binding *entities.ExternalAccountBinding) error {
	if m.err != nil {
		return m.err
	}
	m.bindings[binding.ID] = binding
	return nil
}

func (m *mockEABDAO) SaveWithCondition(_ context.Context, _ *entities.ExternalAccountBinding, _ qrdbsdk.Condition) error {
	panic("not implemented")
}

func (m *mockEABDAO) GetByNaturalKey(_ context.Context, _ string) (*entities.ExternalAccountBinding, error) {
	panic("not implemented")
}

func (m *mockEABDAO) CompareAndSwap(_ context.Context, _, _ *entities.ExternalAccountBinding) (bool, error) {
	panic("not implemented")
}

func (m *mockEABDAO) DeleteIfMatch(_ context.Context, _ *entities.ExternalAccountBinding) (bool, error) {
	panic("not implemented")
}

func (m *mockEABDAO) SaveIfAbsent(_ context.Context, _ *entities.ExternalAccountBinding) (bool, error) {
	panic("not implemented")
}

func (m *mockEABDAO) Get(_ context.Context, id uint64) (*entities.ExternalAccountBinding, error) {
	if m.err != nil {
		return nil, m.err
	}
	for _, b := range m.bindings {
		if b.EntityID() == id {
			return b, nil
		}
	}
	return nil, errors.New("external account binding not found")
}

func (m *mockEABDAO) Delete(_ context.Context, binding *entities.ExternalAccountBinding) error {
	if m.err != nil {
		return m.err
	}
	delete(m.bindings, binding.ID)
	return nil
}

func (m *mockEABDAO) Count(_ context.Context) (int, error) {
	return len(m.bindings), nil
}

func (m *mockEABDAO) Page(_ context.Context, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ExternalAccountBinding], error) {
	panic("not implemented")
}

func (m *mockEABDAO) ForEachPage(_ context.Context, _ qrdbsdk.PageQuery, _ qrdbsdk.PagerFunc[*entities.ExternalAccountBinding]) error {
	panic("not implemented")
}

func (m *mockEABDAO) EntityType() string {
	return "eab"
}

func (m *mockEABDAO) QueryByIndex(_ context.Context, fieldName string, value interface{}) ([]*entities.ExternalAccountBinding, error) {
	if m.err != nil {
		return nil, m.err
	}
	if fieldName == "ID" {
		kid, ok := value.(string)
		if ok {
			if b, found := m.bindings[kid]; found {
				return []*entities.ExternalAccountBinding{b}, nil
			}
		}
	}
	return nil, nil
}

func (m *mockEABDAO) QueryByCompoundIndex(_ context.Context, _ string, _ []interface{}) ([]*entities.ExternalAccountBinding, error) {
	return nil, nil
}

func (m *mockEABDAO) ScanByCompoundIndex(_ context.Context, _ string, _ []interface{}, _, _ interface{}) ([]*entities.ExternalAccountBinding, error) {
	return nil, nil
}

func (m *mockEABDAO) QueryOneByIndex(_ context.Context, fieldName string, value interface{}) (*entities.ExternalAccountBinding, error) {
	if m.err != nil {
		return nil, m.err
	}
	if fieldName == "ID" {
		kid, ok := value.(string)
		if ok {
			if b, found := m.bindings[kid]; found {
				return b, nil
			}
		}
	}
	return nil, errors.New("external account binding not found")
}

func (m *mockEABDAO) ScanByIndex(_ context.Context, _ string, _, _ interface{}) ([]*entities.ExternalAccountBinding, error) {
	panic("not implemented")
}

func (m *mockEABDAO) PageByIndex(_ context.Context, _ string, _ interface{}, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ExternalAccountBinding], error) {
	panic("not implemented")
}

func (m *mockEABDAO) CountByIndex(_ context.Context, _ string, _ interface{}) (int, error) {
	panic("not implemented")
}

func (m *mockEABDAO) Find(_ context.Context) *qrdbsdk.QueryBuilder[*entities.ExternalAccountBinding] {
	panic("not implemented")
}

// TestVerifyMACInvalidSignature tests verifyMAC with invalid signature
func TestVerifyMACInvalidSignature(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	message := []byte("test message")
	invalidSig := "invalid-base64!!!"

	err := verifyMAC("HS256", key, message, invalidSig)
	assert.Error(t, err)
}

// TestVerifyMACMismatch tests verifyMAC with mismatched signature
func TestVerifyMACMismatch(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	message := []byte("test message")
	wrongSig := base64.RawURLEncoding.EncodeToString([]byte("wrong signature"))

	err := verifyMAC("HS256", key, message, wrongSig)
	assert.Error(t, err)
}

// TestVerifyMACUnsupportedAlgorithm tests verifyMAC with unsupported algorithm
func TestVerifyMACUnsupportedAlgorithm(t *testing.T) {
	key := make([]byte, 32)
	_, _ = rand.Read(key)

	message := []byte("test message")
	sig := base64.RawURLEncoding.EncodeToString([]byte("signature"))

	err := verifyMAC("UNSUPPORTED", key, message, sig)
	assert.Error(t, err)
}

// TestJwkKeysMatchDifferentTypes tests jwkKeysMatch with different key types
func TestJwkKeysMatchDifferentTypes(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "RSA",
		"n":   "test-n",
		"e":   "test-e",
	}
	key2 := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "test-x",
		"y":   "test-y",
	}

	assert.False(t, jwkKeysMatch(key1, key2))
}

// TestJwkKeysMatchMissingKty tests jwkKeysMatch when kty is missing
func TestJwkKeysMatchMissingKty(t *testing.T) {
	key1 := map[string]interface{}{
		"n": "test-n",
	}
	key2 := map[string]interface{}{
		"kty": "RSA",
		"n":   "test-n",
	}

	assert.False(t, jwkKeysMatch(key1, key2))
}

// TestJwkKeysMatchUnknownType tests jwkKeysMatch with unknown key type
func TestJwkKeysMatchUnknownType(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "UNKNOWN",
		"foo": "bar",
	}
	key2 := map[string]interface{}{
		"kty": "UNKNOWN",
		"foo": "bar",
	}

	// Unknown types fall through to JSON comparison
	assert.True(t, jwkKeysMatch(key1, key2))
}

// TestJwkKeysMatchUnknownTypeMarshalFailure verifies that when the fallback
// JSON comparison for an unrecognized kty cannot marshal one of the keys, the
// keys are reported as not matching rather than as equal. Before this was
// fixed, a marshal failure produced two empty (nil) byte slices, and
// bytes.Equal(nil, nil) is true — turning an internal error into a false
// positive on a security-relevant key comparison.
func TestJwkKeysMatchUnknownTypeMarshalFailure(t *testing.T) {
	key1 := map[string]interface{}{
		"kty": "UNKNOWN",
		// func values are never JSON-marshalable, forcing json.Marshal to
		// fail the way it would for any unmarshalable value that reached
		// this map through some path other than json.Unmarshal.
		"foo": func() {},
	}
	key2 := map[string]interface{}{
		"kty": "UNKNOWN",
		"foo": "bar",
	}

	assert.False(t, jwkKeysMatch(key1, key2))
	// Also verify the failure isn't masked when both sides fail to marshal.
	assert.False(t, jwkKeysMatch(key1, key1))
}

// TestVerifyMACHS384Gap tests verifyMAC with HS384 algorithm
func TestVerifyMACHS384Gap(t *testing.T) {
	key := make([]byte, 48) // 384 bits
	_, _ = rand.Read(key)

	message := []byte("test message")
	wrongSig := base64.RawURLEncoding.EncodeToString(make([]byte, 48))

	err := verifyMAC("HS384", key, message, wrongSig)
	assert.Error(t, err) // Wrong signature should fail
}

// TestVerifyMACHS512Gap tests verifyMAC with HS512 algorithm
func TestVerifyMACHS512Gap(t *testing.T) {
	key := make([]byte, 64) // 512 bits
	_, _ = rand.Read(key)

	message := []byte("test message")
	wrongSig := base64.RawURLEncoding.EncodeToString(make([]byte, 64))

	err := verifyMAC("HS512", key, message, wrongSig)
	assert.Error(t, err) // Wrong signature should fail
}

func TestEABVerify_NoncePresent(t *testing.T) {
	dao := newMockEABDAO()
	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")
	ctx := context.Background()

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg:   "HS256",
		KID:   "kid-1",
		URL:   "https://acme.test/acme/new-account",
		Nonce: "some-nonce",
	}
	jwk := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}
	eabJWS := buildEABJWS(t, header, jwk, []byte("test-mac-key-32-bytes-long------"))

	_, err := verifier.Verify(ctx, eabJWS, jwk)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nonce")
}

func TestEABVerify_AsymmetricAlgorithm(t *testing.T) {
	dao := newMockEABDAO()
	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")
	ctx := context.Background()

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "RS256",
		KID: "kid-1",
		URL: "https://acme.test/acme/new-account",
	}
	jwk := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}
	eabJWS := buildEABJWS(t, header, jwk, []byte("test-mac-key-32-bytes-long------"))

	_, err := verifier.Verify(ctx, eabJWS, jwk)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "symmetric")
}

func TestEABVerify_URLMismatch(t *testing.T) {
	dao := newMockEABDAO()
	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")
	ctx := context.Background()

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: "kid-1",
		URL: "https://wrong.url/acme/new-account",
	}
	jwk := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}
	eabJWS := buildEABJWS(t, header, jwk, []byte("test-mac-key-32-bytes-long------"))

	_, err := verifier.Verify(ctx, eabJWS, jwk)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "URL mismatch")
}

func TestEABVerify_BindingNotFound(t *testing.T) {
	dao := newMockEABDAO()
	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")
	ctx := context.Background()

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: "nonexistent-kid",
		URL: "https://acme.test/acme/new-account",
	}
	jwk := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}
	eabJWS := buildEABJWS(t, header, jwk, []byte("test-mac-key-32-bytes-long------"))

	_, err := verifier.Verify(ctx, eabJWS, jwk)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "not found")
}

func TestEABVerify_BindingExpired(t *testing.T) {
	dao := newMockEABDAO()
	kid := "expired-kid"
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)

	// Set ExpiresAt to a past time so IsExpired() returns true
	pastTime := time.Now().Add(-1 * time.Hour)
	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusActive, // Active but expired by time
		ExpiresAt:    &pastTime,
	}
	err = dao.Save(context.Background(), binding)
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: "https://acme.test/acme/new-account",
	}
	jwk := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}
	eabJWS := buildEABJWS(t, header, jwk, macKey)

	_, err = verifier.Verify(context.Background(), eabJWS, jwk)
	require.Error(t, err)
	assert.ErrorIs(t, err, storage.ErrExternalAccountBindingExpired)
}

func TestEABVerify_BindingUsed(t *testing.T) {
	dao := newMockEABDAO()
	kid := "used-kid"
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusUsed,
	}
	err = dao.Save(context.Background(), binding)
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: "https://acme.test/acme/new-account",
	}
	jwk := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}
	eabJWS := buildEABJWS(t, header, jwk, macKey)

	_, err = verifier.Verify(context.Background(), eabJWS, jwk)
	require.Error(t, err)
	assert.ErrorIs(t, err, storage.ErrExternalAccountBindingUsed)
}

func TestEABVerify_BindingRevoked(t *testing.T) {
	dao := newMockEABDAO()
	kid := "revoked-kid"
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusRevoked,
	}
	err = dao.Save(context.Background(), binding)
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: "https://acme.test/acme/new-account",
	}
	jwk := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}
	eabJWS := buildEABJWS(t, header, jwk, macKey)

	_, err = verifier.Verify(context.Background(), eabJWS, jwk)
	require.Error(t, err)
	assert.ErrorIs(t, err, storage.ErrExternalAccountBindingRevoked)
}

func TestEABVerify_AlgorithmMismatch(t *testing.T) {
	dao := newMockEABDAO()
	kid := "algo-mismatch-kid"
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS512",
		Status:       entities.EABStatusActive,
	}
	err = dao.Save(context.Background(), binding)
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: "https://acme.test/acme/new-account",
	}
	jwk := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}
	eabJWS := buildEABJWS(t, header, jwk, macKey)

	_, err = verifier.Verify(context.Background(), eabJWS, jwk)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "algorithm mismatch")
}

func TestEABVerify_PayloadKeyMismatch(t *testing.T) {
	dao := newMockEABDAO()
	kid := "key-mismatch-kid"
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusActive,
	}
	err = dao.Save(context.Background(), binding)
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")

	differentKey := mustGenerateECKey(t)
	accountJWK := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: "https://acme.test/acme/new-account",
	}
	payloadJWK := &jose.JSONWebKey{Key: differentKey.Public()}
	eabJWS := buildEABJWS(t, header, payloadJWK, macKey)

	_, err = verifier.Verify(context.Background(), eabJWS, accountJWK)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "key mismatch")
}

func TestEABVerify_InvalidMACSignature(t *testing.T) {
	dao := newMockEABDAO()
	kid := "bad-sig-kid"
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusActive,
	}
	err = dao.Save(context.Background(), binding)
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")

	accountKey := mustGenerateECKey(t)
	accountJWK := &jose.JSONWebKey{Key: accountKey.Public()}

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: "https://acme.test/acme/new-account",
	}

	wrongMACKey := make([]byte, 32)
	_, err = rand.Read(wrongMACKey)
	require.NoError(t, err)
	eabJWS := buildEABJWS(t, header, accountJWK, wrongMACKey)

	_, err = verifier.Verify(context.Background(), eabJWS, accountJWK)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "MAC verification failed")
}

func TestEABVerify_InvalidPayloadBase64(t *testing.T) {
	dao := newMockEABDAO()
	kid := "bad-payload-kid"
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusActive,
	}
	err = dao.Save(context.Background(), binding)
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")

	accountJWK := &jose.JSONWebKey{Key: mustGenerateECKey(t).Public()}

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: "https://acme.test/acme/new-account",
	}
	headerBytes, err := json.Marshal(header)
	require.NoError(t, err)
	protectedB64 := base64.RawURLEncoding.EncodeToString(headerBytes)

	eabJWS := map[string]interface{}{
		"protected": protectedB64,
		"payload":   "!!!invalid-base64!!!",
		"signature": "dummysig",
	}

	_, err = verifier.Verify(context.Background(), eabJWS, accountJWK)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decode payload")
}

func TestEABVerify_InvalidMACKeyBase64(t *testing.T) {
	dao := newMockEABDAO()
	kid := "bad-mackey-kid"

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       "!!!invalid-base64!!!",
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusActive,
	}
	err := dao.Save(context.Background(), binding)
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")

	accountKey := mustGenerateECKey(t)
	accountJWK := &jose.JSONWebKey{Key: accountKey.Public()}

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: "https://acme.test/acme/new-account",
	}
	eabJWS := buildEABJWS(t, header, accountJWK, []byte("dummy-key-for-signing-----------"))

	_, err = verifier.Verify(context.Background(), eabJWS, accountJWK)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decode MAC key")
}

func TestEABVerify_Success(t *testing.T) {
	dao := newMockEABDAO()
	kid := "valid-kid"
	macKey := make([]byte, 32)
	_, err := rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:                kid,
		MACKey:            base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm:      "HS256",
		Status:            entities.EABStatusActive,
		ExternalAccountID: "ext-acct-1",
	}
	err = dao.Save(context.Background(), binding)
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(dao, "https://acme.test/acme/new-account")

	accountKey := mustGenerateECKey(t)
	accountJWK := &jose.JSONWebKey{Key: accountKey.Public()}

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: "https://acme.test/acme/new-account",
	}
	eabJWS := buildEABJWS(t, header, accountJWK, macKey)

	result, err := verifier.Verify(context.Background(), eabJWS, accountJWK)
	require.NoError(t, err)
	assert.Equal(t, kid, result.ID)
	assert.Equal(t, "ext-acct-1", result.ExternalAccountID)
}

func TestCreateExternalAccountBinding_UnsupportedAlgorithm(t *testing.T) {
	_, err := CreateExternalAccountBinding("kid1", "ext1", "RS256")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported MAC algorithm")
}

func TestCreateExternalAccountBinding_HS384(t *testing.T) {
	binding, err := CreateExternalAccountBinding("kid1", "ext1", "HS384")
	require.NoError(t, err)
	assert.Equal(t, "kid1", binding.ID)
	assert.Equal(t, "HS384", binding.MACAlgorithm)
	macKeyBytes, err := base64.RawURLEncoding.DecodeString(binding.MACKey)
	require.NoError(t, err)
	assert.Len(t, macKeyBytes, 48)
}

func TestCreateExternalAccountBinding_HS512(t *testing.T) {
	binding, err := CreateExternalAccountBinding("kid2", "ext2", "HS512")
	require.NoError(t, err)
	assert.Equal(t, "HS512", binding.MACAlgorithm)
	macKeyBytes, err := base64.RawURLEncoding.DecodeString(binding.MACKey)
	require.NoError(t, err)
	assert.Len(t, macKeyBytes, 64)
}

func TestVerifyMAC_UnsupportedAlgorithm(t *testing.T) {
	err := verifyMAC("HS999", []byte("key"), []byte("msg"), "c2ln")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported algorithm")
}

func TestVerifyMAC_InvalidSignatureBase64(t *testing.T) {
	// 32 bytes: a real EAB key is never this short, and crypto/hmac refuses
	// any key under 112 bits (14 bytes) under GODEBUG=fips140=only, which
	// would otherwise report the wrong cause for this bad-base64 signature.
	key := []byte("32-byte-eab-hmac-key-for-tests!!")
	err := verifyMAC("HS256", key, []byte("msg"), "!!!invalid!!!")
	require.Error(t, err)
	assert.Contains(t, err.Error(), "decode signature")
}

func TestCoveragePush_JwkKeysMatch_RSA(t *testing.T) {
	a := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus123",
		"e":   "AQAB",
	}
	b := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus123",
		"e":   "AQAB",
	}

	assert.True(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_JwkKeysMatch_RSA_Mismatch(t *testing.T) {
	a := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus123",
		"e":   "AQAB",
	}
	b := map[string]interface{}{
		"kty": "RSA",
		"n":   "different",
		"e":   "AQAB",
	}

	assert.False(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_JwkKeysMatch_EC(t *testing.T) {
	a := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "x123",
		"y":   "y123",
	}
	b := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "x123",
		"y":   "y123",
	}

	assert.True(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_JwkKeysMatch_EC_Mismatch(t *testing.T) {
	a := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
		"x":   "x123",
		"y":   "y123",
	}
	b := map[string]interface{}{
		"kty": "EC",
		"crv": "P-384",
		"x":   "x123",
		"y":   "y123",
	}

	assert.False(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_JwkKeysMatch_OKP(t *testing.T) {
	a := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "publickey123",
	}
	b := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "publickey123",
	}

	assert.True(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_JwkKeysMatch_OKP_Mismatch(t *testing.T) {
	a := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "publickey123",
	}
	b := map[string]interface{}{
		"kty": "OKP",
		"crv": "Ed25519",
		"x":   "different",
	}

	assert.False(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_JwkKeysMatch_UnknownType(t *testing.T) {
	a := map[string]interface{}{
		"kty":  "UNKNOWN",
		"data": "same",
	}
	b := map[string]interface{}{
		"kty":  "UNKNOWN",
		"data": "same",
	}

	assert.True(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_JwkKeysMatch_UnknownType_Mismatch(t *testing.T) {
	a := map[string]interface{}{
		"kty":  "UNKNOWN",
		"data": "value1",
	}
	b := map[string]interface{}{
		"kty":  "UNKNOWN",
		"data": "value2",
	}

	assert.False(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_JwkKeysMatch_MissingKty(t *testing.T) {
	a := map[string]interface{}{
		"n": "modulus123",
	}
	b := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus123",
	}

	assert.False(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_JwkKeysMatch_TypeMismatch(t *testing.T) {
	a := map[string]interface{}{
		"kty": "RSA",
		"n":   "modulus123",
	}
	b := map[string]interface{}{
		"kty": "EC",
		"crv": "P-256",
	}

	assert.False(t, jwkKeysMatch(a, b))
}

func TestCoveragePush_VerifyMAC_HS256(t *testing.T) {
	// Create binding to verify MAC generation works
	binding, err := CreateExternalAccountBinding("kid", "external", "HS256")
	require.NoError(t, err)
	assert.NotNil(t, binding)
}

func TestCoveragePush_VerifyMAC_UnsupportedAlgorithm(t *testing.T) {
	err := verifyMAC("UNSUPPORTED", []byte("key"), []byte("message"), "signature")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported algorithm")
}

func TestCoveragePush_VerifyMAC_InvalidSignatureBase64(t *testing.T) {
	// 32 bytes: a real EAB key is never this short, and crypto/hmac refuses
	// any key under 112 bits (14 bytes) under GODEBUG=fips140=only, which
	// would otherwise report the wrong cause for this bad-base64 signature.
	key := []byte("32-byte-eab-hmac-key-for-tests!!")
	err := verifyMAC("HS256", key, []byte("message"), "invalid base64!")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to decode signature")
}

func TestCoveragePush_CreateExternalAccountBinding_DefaultAlgorithm(t *testing.T) {
	binding, err := CreateExternalAccountBinding("kid", "external", "")
	require.NoError(t, err)
	assert.Equal(t, "HS256", binding.MACAlgorithm)
	assert.Equal(t, 32, len(mustDecodeBase64CovPush(t, binding.MACKey)))
}

func TestCoveragePush_CreateExternalAccountBinding_HS384(t *testing.T) {
	binding, err := CreateExternalAccountBinding("kid", "external", "HS384")
	require.NoError(t, err)
	assert.Equal(t, "HS384", binding.MACAlgorithm)
	assert.Equal(t, 48, len(mustDecodeBase64CovPush(t, binding.MACKey)))
}

func TestCoveragePush_CreateExternalAccountBinding_HS512(t *testing.T) {
	binding, err := CreateExternalAccountBinding("kid", "external", "HS512")
	require.NoError(t, err)
	assert.Equal(t, "HS512", binding.MACAlgorithm)
	assert.Equal(t, 64, len(mustDecodeBase64CovPush(t, binding.MACKey)))
}

func TestCoveragePush_CreateExternalAccountBinding_UnsupportedAlgorithm(t *testing.T) {
	binding, err := CreateExternalAccountBinding("kid", "external", "RS256")
	assert.Error(t, err)
	assert.Nil(t, binding)
	var caErr *caerrors.TrustedCAError
	assert.ErrorAs(t, err, &caErr)
	assert.Equal(t, caerrors.Malformed, caErr.Type)
}

func mustDecodeBase64CovPush(t *testing.T, s string) []byte {
	b, err := base64.RawURLEncoding.DecodeString(s)
	require.NoError(t, err)
	return b
}

func TestCoveragePush_IsSymmetricAlgorithm(t *testing.T) {
	assert.True(t, isSymmetricAlgorithm("HS256"))
	assert.True(t, isSymmetricAlgorithm("HS384"))
	assert.True(t, isSymmetricAlgorithm("HS512"))
	assert.False(t, isSymmetricAlgorithm("RS256"))
	assert.False(t, isSymmetricAlgorithm("ES256"))
	assert.False(t, isSymmetricAlgorithm(""))
}

func TestCoveragePush_ExternalAccountBindingVerifier_InvalidJWSFormat(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Create DAO mock
	eabDAO, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(eabDAO, "https://example.com/acme/new-account")

	key := generateTestKey(t)

	// Pass an invalid EAB JWS (not a proper structure)
	invalidJWS := "invalid-jws-string"

	ctx := context.Background()
	binding, err := verifier.Verify(ctx, invalidJWS, key.JWK)

	assert.Error(t, err)
	assert.Nil(t, binding)
}

func TestCoveragePush_ExternalAccountBindingVerifier_InvalidProtectedHeader(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	eabDAO, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)

	verifier := NewExternalAccountBindingVerifier(eabDAO, "https://example.com/acme/new-account")

	key := generateTestKey(t)

	// Pass JWS with invalid base64 in protected header
	invalidJWS := map[string]string{
		"protected": "!!!invalid-base64!!!",
		"payload":   base64.RawURLEncoding.EncodeToString([]byte("{}")),
		"signature": base64.RawURLEncoding.EncodeToString([]byte("sig")),
	}

	ctx := context.Background()
	binding, err := verifier.Verify(ctx, invalidJWS, key.JWK)

	assert.Error(t, err)
	assert.Nil(t, binding)
}
