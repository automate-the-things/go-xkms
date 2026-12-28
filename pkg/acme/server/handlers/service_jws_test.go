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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestParseKID_NoSignaturesCoverage(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Create request with JWS that has no signatures (invalid JWS)
	req := httptest.NewRequest(http.MethodPost, "/test", strings.NewReader(`{"signatures":[]}`))

	ctx := context.Background()
	_, _, err := service.parseKID(ctx, req)
	assert.Error(t, err)
}

func TestJWKThumbprint_RSACoverage(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)

	thumbprint, err := JWKThumbprint(&rsaKey.PublicKey)
	assert.NoError(t, err)
	assert.NotEmpty(t, thumbprint)
}

func TestJWKThumbprint_UnsupportedKeyTypeCoverage(t *testing.T) {
	_, err := JWKThumbprint("unsupported")
	assert.ErrorIs(t, err, ErrUnsupportedKeyType)
}

func TestAccountIDFromPublicKeyCoverage(t *testing.T) {
	key := generateTestKey(t)
	id, err := AccountIDFromPublicKey(key.PublicKey)
	assert.NoError(t, err)
	assert.NotZero(t, id)

	// Same key should generate same ID
	id2, err := AccountIDFromPublicKey(key.PublicKey)
	assert.NoError(t, err)
	assert.Equal(t, id, id2)
}

func TestParseAccountIDCoverage(t *testing.T) {
	t.Run("valid URL", func(t *testing.T) {
		id, err := ParseAccountID("https://example.com/acme/account/12345")
		assert.NoError(t, err)
		assert.Equal(t, uint64(12345), id)
	})

	t.Run("invalid URL", func(t *testing.T) {
		_, err := ParseAccountID("https://example.com/acme/account/invalid")
		assert.ErrorIs(t, err, ErrInvalidAccountID)
	})
}

func TestKeyAuthorizationCoverage(t *testing.T) {
	key := generateTestKey(t)
	auth, err := KeyAuthorization("test-token", key.PublicKey)
	assert.NoError(t, err)
	assert.Contains(t, auth, "test-token.")
}

// TestParseKID_AccountNotFoundPath tests parseKID when account doesn't exist
func TestParseKID_AccountNotFoundPath(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	_ = createTestAccount(t, service, key)

	nonExistentID := uint64(9999999999)

	nonce, err := service.GetNonceService().Generate()
	require.NoError(t, err)

	payload := map[string]interface{}{"test": "data"}
	payloadBytes, err := json.Marshal(payload)
	require.NoError(t, err)

	signerOpts := &jose.SignerOptions{
		NonceSource: &staticNonceSource{nonce: nonce},
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": service.baseRESTURI + "/acme/account/9999999999",
			"kid": service.baseRESTURI + "/acme/account/9999999999",
		},
	}

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       key.PrivateKey,
	}, signerOpts)
	require.NoError(t, err)

	jws, err := signer.Sign(payloadBytes)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/account/9999999999", strings.NewReader(jws.FullSerialize()))
	req.Header.Set("Content-Type", "application/jose+json")

	ctx := context.Background()
	account, _, err := service.parseKID(ctx, req)
	assert.Nil(t, account)
	assert.Error(t, err)
	assert.True(t, err == ErrAccountNotFound, "expected ErrAccountNotFound, got %v", err)
	_ = nonExistentID
}

// TestParseKID_KIDAndJWKBothPresent tests parseKID when both KID and JWK are present
func TestParseKID_KIDAndJWKBothPresent(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	nonce, err := service.GetNonceService().Generate()
	require.NoError(t, err)

	payload := map[string]interface{}{"test": "data"}
	payloadBytes, err := json.Marshal(payload)
	require.NoError(t, err)

	signerOpts := &jose.SignerOptions{
		NonceSource: &staticNonceSource{nonce: nonce},
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": service.baseRESTURI + "/acme/account/" + string(rune(account.ID)),
			"kid": service.baseRESTURI + "/acme/account/" + string(rune(account.ID)),
		},
		EmbedJWK: true,
	}

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       key.PrivateKey,
	}, signerOpts)
	require.NoError(t, err)

	jws, err := signer.Sign(payloadBytes)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/account/"+string(rune(account.ID)), strings.NewReader(jws.FullSerialize()))
	req.Header.Set("Content-Type", "application/jose+json")

	ctx := context.Background()
	parsedAccount, _, err := service.parseKID(ctx, req)
	assert.Nil(t, parsedAccount)
	assert.ErrorIs(t, err, ErrKIDAndJWKNotAllowed)
}

// TestParseKID_DeactivatedAccount tests parseKID with deactivated account
func TestParseKID_DeactivatedAccount(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	ctx := context.Background()
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)

	account.Status = common.StatusDeactivated
	err = accountDAO.Save(ctx, account)
	require.NoError(t, err)

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	parsedAccount, _, err := service.parseKID(ctx, req)
	assert.Nil(t, parsedAccount)
	assert.ErrorIs(t, err, ErrAccountDeactivated)
}

// TestParseJWS_NoSignatures tests parseJWS when JWS has no signatures
func TestParseJWS_NoSignatures(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	malformedJWS := `{"protected":"eyJhbGciOiJFUzI1NiJ9","payload":"e30"}`

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/new-account", strings.NewReader(malformedJWS))
	req.Header.Set("Content-Type", "application/jose+json")

	jwk, payload, err := service.parseJWS(req)
	assert.Nil(t, jwk)
	assert.Nil(t, payload)
	assert.Error(t, err)
}

// generateTestKeyP521ForCoverage creates a P-521 ECDSA test key pair and its
// JWK representation.
func generateTestKeyP521ForCoverage(t *testing.T) *TestKey {
	privateKey, err := ecdsa.GenerateKey(elliptic.P521(), rand.Reader)
	require.NoError(t, err)

	jwk := &jose.JSONWebKey{
		Key:       privateKey,
		KeyID:     "",
		Algorithm: string(jose.ES512),
		Use:       "sig",
	}

	return &TestKey{
		PrivateKey: privateKey,
		PublicKey:  privateKey.Public(),
		JWK:        jwk,
	}
}

// TestJWKThumbprint_ECDSA_P521Key tests JWK thumbprint for ECDSA P-521 key
func TestJWKThumbprint_ECDSA_P521Key(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKeyP521ForCoverage(t)

	thumbprint, err := JWKThumbprint(key.PublicKey)
	assert.NoError(t, err)
	assert.NotEmpty(t, thumbprint)
	_ = service
}

func TestCoveragePush_ParseKID_InvalidNonce(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create JWS with invalid nonce (not in store)
	payload := map[string]interface{}{"test": "data"}
	payloadBytes, err := json.Marshal(payload)
	require.NoError(t, err)

	signerOpts := &jose.SignerOptions{
		NonceSource: &staticNonceSource{nonce: "invalid-nonce-not-in-store"},
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": service.baseRESTURI + "/acme/account/" + fmt.Sprintf("%d", account.ID),
			"kid": fmt.Sprintf("%s/acme/account/%d", service.baseRESTURI, account.ID),
		},
	}

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       key.PrivateKey,
	}, signerOpts)
	require.NoError(t, err)

	jws, err := signer.Sign(payloadBytes)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/account/"+fmt.Sprintf("%d", account.ID), strings.NewReader(jws.FullSerialize()))

	ctx := context.Background()
	parsedAccount, parsedPayload, err := service.parseKID(ctx, req)

	assert.Error(t, err)
	assert.Nil(t, parsedAccount)
	assert.Nil(t, parsedPayload)
}

func TestCoveragePush_ParseKID_InvalidSignature(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Get a valid nonce
	nonce, err := service.GetNonceService().Generate()
	require.NoError(t, err)

	// Create JWS with correct key
	payload := map[string]interface{}{"test": "data"}
	payloadBytes, err := json.Marshal(payload)
	require.NoError(t, err)

	signerOpts := &jose.SignerOptions{
		NonceSource: &staticNonceSource{nonce: nonce},
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": service.baseRESTURI + "/acme/account/" + fmt.Sprintf("%d", account.ID),
			"kid": fmt.Sprintf("%s/acme/account/%d", service.baseRESTURI, account.ID),
		},
	}

	// Sign with a DIFFERENT key than what's stored in the account
	wrongKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       wrongKey,
	}, signerOpts)
	require.NoError(t, err)

	jws, err := signer.Sign(payloadBytes)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/account/"+fmt.Sprintf("%d", account.ID), strings.NewReader(jws.FullSerialize()))

	ctx := context.Background()
	parsedAccount, parsedPayload, err := service.parseKID(ctx, req)

	assert.ErrorIs(t, err, ErrInvalidJWSSignature)
	assert.Nil(t, parsedAccount)
	assert.Nil(t, parsedPayload)
}

func TestCoveragePush_ParseJWS_NoSignatures(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Create a JWS-like structure with no signatures
	invalidJWS := `{"payload":"dGVzdA","signatures":[]}`

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/new-account", strings.NewReader(invalidJWS))

	jwk, payload, err := service.parseJWS(req)
	assert.Error(t, err)
	assert.Nil(t, jwk)
	assert.Nil(t, payload)
}

func TestCoveragePush_ParseKID_NoSignatures(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Create a JWS-like structure with no signatures
	invalidJWS := `{"payload":"dGVzdA","signatures":[]}`

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/account/123", strings.NewReader(invalidJWS))

	ctx := context.Background()
	account, payload, err := service.parseKID(ctx, req)
	assert.Error(t, err)
	assert.Nil(t, account)
	assert.Nil(t, payload)
}
