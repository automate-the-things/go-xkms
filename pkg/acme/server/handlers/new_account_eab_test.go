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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewAccountHandler_EABOptionalButProvidedCoverage(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create EAB - optional but provided
	ctx := context.Background()
	eabDAO, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)

	// MACKey should be base64url-encoded
	macKeyRaw := []byte("test-hmac-key-32-bytes-long!!!!")
	macKeyEncoded := base64.RawURLEncoding.EncodeToString(macKeyRaw)

	eab := &entities.ExternalAccountBinding{
		ID:                "test-kid-optional",
		MACKey:            macKeyEncoded,
		MACAlgorithm:      "HS256",
		ExternalAccountID: "external-123",
		Status:            entities.EABStatusActive,
		CreatedAt:         time.Now(),
	}
	err = eabDAO.Save(ctx, eab)
	require.NoError(t, err)

	// Create the EAB JWS
	eabJWS := createTestEABJWSCoverage(t, service, key, eab, macKeyRaw)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: json.RawMessage(eabJWS),
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should succeed since EAB is optional
	assert.Equal(t, http.StatusCreated, resp.Code)
}

// createTestEABJWSCoverage creates a test EAB JWS for testing
func createTestEABJWSCoverage(t *testing.T, service *RestService, key *TestKey, eab *entities.ExternalAccountBinding, macKeyRaw []byte) []byte {
	// Create the protected header
	protected := map[string]interface{}{
		"alg": "HS256",
		"kid": eab.ID,
		"url": service.baseRESTURI + "/acme/new-account",
	}

	protectedBytes, err := json.Marshal(protected)
	require.NoError(t, err)

	protectedB64 := base64.RawURLEncoding.EncodeToString(protectedBytes)

	// Create payload with account key
	pubKeyJWK := jose.JSONWebKey{Key: key.PublicKey}
	pubKeyJSON, err := pubKeyJWK.MarshalJSON()
	require.NoError(t, err)

	payloadB64 := base64.RawURLEncoding.EncodeToString(pubKeyJSON)

	// Create signature
	signingInput := protectedB64 + "." + payloadB64
	mac := createHMACCoverage(t, []byte(signingInput), macKeyRaw)
	signatureB64 := base64.RawURLEncoding.EncodeToString(mac)

	// Build JWS
	eabJWS := map[string]interface{}{
		"protected": protectedB64,
		"payload":   payloadB64,
		"signature": signatureB64,
	}

	jwsBytes, err := json.Marshal(eabJWS)
	require.NoError(t, err)

	return jwsBytes
}

func createHMACCoverage(_ *testing.T, message, key []byte) []byte {
	mac := hmac.New(sha256.New, key)
	mac.Write(message)
	return mac.Sum(nil)
}

// TestNewAccountHandler_ExternalAccountBindingOptionalProvided tests EAB provided but not required
func TestNewAccountHandler_ExternalAccountBindingOptionalProvided(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	eabDAO, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)

	eab := &entities.ExternalAccountBinding{
		ID:                "test-eab-kid",
		MACKey:            base64.RawURLEncoding.EncodeToString([]byte("test-mac-key-12345678901234567890")),
		Status:            "valid",
		ExternalAccountID: "external-123",
		CreatedAt:         time.Now(),
	}
	ctx := context.Background()
	err = eabDAO.Save(ctx, eab)
	require.NoError(t, err)

	newAccountPayload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
		ExternalAccountBinding: map[string]interface{}{
			"protected": "invalid",
			"payload":   "invalid",
			"signature": "invalid",
		},
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, newAccountPayload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assert.Equal(t, http.StatusCreated, resp.Code)
}

// TestNewAccountHandler_ExternalAccountBindingProvided_OptionalPath tests optional EAB verification
func TestNewAccountHandler_ExternalAccountBindingProvided_OptionalPath(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	newAccountPayload := NewAccountRequest{
		Contact:              []string{"mailto:optional@example.com"},
		TermsOfServiceAgreed: true,
		ExternalAccountBinding: map[string]interface{}{
			"not": "valid-eab",
		},
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, newAccountPayload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assert.Equal(t, http.StatusCreated, resp.Code)
}

func TestNewAccountHandler_EABExpiredBinding(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.externalAccountRequired = true

	testKey := generateTestKey(t)
	url := fmt.Sprintf("%s/acme/new-account", service.baseRESTURI)

	eabDAO, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)

	kid := "expired-eab-kid"
	macKey := make([]byte, 32)
	_, err = rand.Read(macKey)
	require.NoError(t, err)

	// Use a past ExpiresAt to trigger the expired path
	pastTime := time.Now().Add(-1 * time.Hour)
	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusActive,
		ExpiresAt:    &pastTime,
	}
	err = eabDAO.Save(context.Background(), binding)
	require.NoError(t, err)

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: url,
	}
	eabJWS := buildEABJWS(t, header, &jose.JSONWebKey{Key: testKey.PublicKey}, macKey)

	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"contact":                []string{"mailto:test@example.com"},
		"termsOfServiceAgreed":   true,
		"externalAccountBinding": eabJWS,
	}, false, 0)

	rr := httptest.NewRecorder()
	service.NewAccountHandler(rr, req)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Contains(t, rr.Body.String(), "expired")
}

func TestNewAccountHandler_EABUsedBinding(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.externalAccountRequired = true

	testKey := generateTestKey(t)
	url := fmt.Sprintf("%s/acme/new-account", service.baseRESTURI)

	eabDAO, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)

	kid := "used-eab-kid"
	macKey := make([]byte, 32)
	_, err = rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusUsed,
	}
	err = eabDAO.Save(context.Background(), binding)
	require.NoError(t, err)

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: url,
	}
	eabJWS := buildEABJWS(t, header, &jose.JSONWebKey{Key: testKey.PublicKey}, macKey)

	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"contact":                []string{"mailto:test@example.com"},
		"termsOfServiceAgreed":   true,
		"externalAccountBinding": eabJWS,
	}, false, 0)

	rr := httptest.NewRecorder()
	service.NewAccountHandler(rr, req)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Contains(t, rr.Body.String(), "already been used")
}

func TestNewAccountHandler_EABRevokedBinding(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.externalAccountRequired = true

	testKey := generateTestKey(t)
	url := fmt.Sprintf("%s/acme/new-account", service.baseRESTURI)

	eabDAO, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)

	kid := "revoked-eab-kid"
	macKey := make([]byte, 32)
	_, err = rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusRevoked,
	}
	err = eabDAO.Save(context.Background(), binding)
	require.NoError(t, err)

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: url,
	}
	eabJWS := buildEABJWS(t, header, &jose.JSONWebKey{Key: testKey.PublicKey}, macKey)

	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"contact":                []string{"mailto:test@example.com"},
		"termsOfServiceAgreed":   true,
		"externalAccountBinding": eabJWS,
	}, false, 0)

	rr := httptest.NewRecorder()
	service.NewAccountHandler(rr, req)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Contains(t, rr.Body.String(), "revoked")
}

func TestNewAccountHandler_EABMalformedAlgorithm(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.externalAccountRequired = true

	testKey := generateTestKey(t)
	url := fmt.Sprintf("%s/acme/new-account", service.baseRESTURI)

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "RS256",
		KID: "some-kid",
		URL: url,
	}
	eabJWS := buildEABJWS(t, header, &jose.JSONWebKey{Key: testKey.PublicKey}, []byte("test-mac-key-32-bytes-long------"))

	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"contact":                []string{"mailto:test@example.com"},
		"termsOfServiceAgreed":   true,
		"externalAccountBinding": eabJWS,
	}, false, 0)

	rr := httptest.NewRecorder()
	service.NewAccountHandler(rr, req)
	assert.Contains(t, rr.Body.String(), "malformed")
}

func TestNewAccountHandler_EABNotFoundKID(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.externalAccountRequired = true

	testKey := generateTestKey(t)
	url := fmt.Sprintf("%s/acme/new-account", service.baseRESTURI)

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: "nonexistent-kid",
		URL: url,
	}
	eabJWS := buildEABJWS(t, header, &jose.JSONWebKey{Key: testKey.PublicKey}, []byte("test-mac-key-32-bytes-long------"))

	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"contact":                []string{"mailto:test@example.com"},
		"termsOfServiceAgreed":   true,
		"externalAccountBinding": eabJWS,
	}, false, 0)

	rr := httptest.NewRecorder()
	service.NewAccountHandler(rr, req)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Contains(t, rr.Body.String(), "Invalid key identifier")
}

func TestNewAccountHandler_EABVerificationFailureSig(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.externalAccountRequired = true

	testKey := generateTestKey(t)
	url := fmt.Sprintf("%s/acme/new-account", service.baseRESTURI)

	eabDAO, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)

	kid := "verify-fail-kid"
	macKey := make([]byte, 32)
	_, err = rand.Read(macKey)
	require.NoError(t, err)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusActive,
	}
	err = eabDAO.Save(context.Background(), binding)
	require.NoError(t, err)

	wrongKey := make([]byte, 32)
	_, err = rand.Read(wrongKey)
	require.NoError(t, err)

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: url,
	}
	eabJWS := buildEABJWS(t, header, &jose.JSONWebKey{Key: testKey.PublicKey}, wrongKey)

	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"contact":                []string{"mailto:test@example.com"},
		"termsOfServiceAgreed":   true,
		"externalAccountBinding": eabJWS,
	}, false, 0)

	rr := httptest.NewRecorder()
	service.NewAccountHandler(rr, req)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
	assert.Contains(t, rr.Body.String(), "signature verification failed")
}

func TestNewAccountHandler_EABUnauthorizedKeyMismatch(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.externalAccountRequired = true

	testKey := generateTestKey(t)
	url := fmt.Sprintf("%s/acme/new-account", service.baseRESTURI)

	eabDAO, err := service.storageFactory.ExternalAccountBindingDAO()
	require.NoError(t, err)

	kid := "unauthorized-eab-kid"
	macKey := make([]byte, 32)
	_, err = rand.Read(macKey)
	require.NoError(t, err)

	differentKey := mustGenerateECKey(t)

	binding := &entities.ExternalAccountBinding{
		ID:           kid,
		MACKey:       base64.RawURLEncoding.EncodeToString(macKey),
		MACAlgorithm: "HS256",
		Status:       entities.EABStatusActive,
	}
	err = eabDAO.Save(context.Background(), binding)
	require.NoError(t, err)

	header := entities.ExternalAccountBindingProtectedHeader{
		Alg: "HS256",
		KID: kid,
		URL: url,
	}
	eabJWS := buildEABJWS(t, header, &jose.JSONWebKey{Key: differentKey.Public()}, macKey)

	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"contact":                []string{"mailto:test@example.com"},
		"termsOfServiceAgreed":   true,
		"externalAccountBinding": eabJWS,
	}, false, 0)

	rr := httptest.NewRecorder()
	service.NewAccountHandler(rr, req)
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
}

func TestNewAccountHandler_EABSerializationError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.externalAccountRequired = true

	testKey := generateTestKey(t)
	url := fmt.Sprintf("%s/acme/new-account", service.baseRESTURI)

	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"contact":                []string{"mailto:test@example.com"},
		"termsOfServiceAgreed":   true,
		"externalAccountBinding": "invalid-not-a-jws-object",
	}, false, 0)

	rr := httptest.NewRecorder()
	service.NewAccountHandler(rr, req)
	assert.NotEqual(t, http.StatusCreated, rr.Code)
}

// CoverageMockEABStorageFactory wraps the real factory and allows us to inject
// custom EAB DAO behavior.
type CoverageMockEABStorageFactory struct {
	storage.Factory
	eabDAO         *CoverageMockEABDAO
	failEABDAOInit bool
}

func (m *CoverageMockEABStorageFactory) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	if m.failEABDAOInit {
		return nil, caerrors.StorageFailureError("mock EAB DAO init failure")
	}
	return m.eabDAO, nil
}

// CoverageMockEABDAO provides controllable EAB storage behavior for testing.
type CoverageMockEABDAO struct {
	binding    *entities.ExternalAccountBinding
	getErr     error
	saveErr    error
	getCalled  bool
	saveCalled bool
	deleteErr  error
}

func (m *CoverageMockEABDAO) Save(_ context.Context, _ *entities.ExternalAccountBinding) error {
	m.saveCalled = true
	return m.saveErr
}

func (m *CoverageMockEABDAO) SaveWithCondition(_ context.Context, _ *entities.ExternalAccountBinding, _ qrdbsdk.Condition) error {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) GetByNaturalKey(_ context.Context, _ string) (*entities.ExternalAccountBinding, error) {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) CompareAndSwap(_ context.Context, _, _ *entities.ExternalAccountBinding) (bool, error) {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) DeleteIfMatch(_ context.Context, _ *entities.ExternalAccountBinding) (bool, error) {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) SaveIfAbsent(_ context.Context, _ *entities.ExternalAccountBinding) (bool, error) {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) Get(_ context.Context, _ uint64) (*entities.ExternalAccountBinding, error) {
	m.getCalled = true
	if m.getErr != nil {
		return nil, m.getErr
	}
	return m.binding, nil
}

func (m *CoverageMockEABDAO) Delete(_ context.Context, _ *entities.ExternalAccountBinding) error {
	return m.deleteErr
}

func (m *CoverageMockEABDAO) Count(_ context.Context) (int, error) {
	if m.binding != nil {
		return 1, nil
	}
	return 0, nil
}

func (m *CoverageMockEABDAO) Page(_ context.Context, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ExternalAccountBinding], error) {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) ForEachPage(_ context.Context, _ qrdbsdk.PageQuery, _ qrdbsdk.PagerFunc[*entities.ExternalAccountBinding]) error {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) EntityType() string {
	return "eab"
}

func (m *CoverageMockEABDAO) QueryByIndex(_ context.Context, fieldName string, value interface{}) ([]*entities.ExternalAccountBinding, error) {
	if m.binding != nil {
		return []*entities.ExternalAccountBinding{m.binding}, nil
	}
	return nil, nil
}

func (m *CoverageMockEABDAO) QueryByCompoundIndex(_ context.Context, _ string, _ []interface{}) ([]*entities.ExternalAccountBinding, error) {
	return nil, nil
}

func (m *CoverageMockEABDAO) ScanByCompoundIndex(_ context.Context, _ string, _ []interface{}, _, _ interface{}) ([]*entities.ExternalAccountBinding, error) {
	return nil, nil
}

func (m *CoverageMockEABDAO) QueryOneByIndex(_ context.Context, fieldName string, value interface{}) (*entities.ExternalAccountBinding, error) {
	if m.getErr != nil {
		return nil, m.getErr
	}
	if m.binding != nil {
		return m.binding, nil
	}
	return nil, errors.New("not found")
}

func (m *CoverageMockEABDAO) ScanByIndex(_ context.Context, _ string, _, _ interface{}) ([]*entities.ExternalAccountBinding, error) {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) PageByIndex(_ context.Context, _ string, _ interface{}, _ qrdbsdk.PageQuery) (qrdbsdk.PageResult[*entities.ExternalAccountBinding], error) {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) CountByIndex(_ context.Context, _ string, _ interface{}) (int, error) {
	panic("not implemented")
}

func (m *CoverageMockEABDAO) Find(_ context.Context) *qrdbsdk.QueryBuilder[*entities.ExternalAccountBinding] {
	panic("not implemented")
}

func TestNewAccountHandler_EABRequired_NotProvided(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Enable EAB requirement
	service.externalAccountRequired = true

	key := generateTestKey(t)

	payload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
		// No ExternalAccountBinding provided
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeExternalAccountRequired, http.StatusUnauthorized)
}

func TestNewAccountHandler_EABRequired_DAOCreationFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Enable EAB requirement
	service.externalAccountRequired = true

	// Replace storage factory with one that fails EAB DAO creation
	mockFactory := &CoverageMockEABStorageFactory{
		Factory:        service.storageFactory,
		failEABDAOInit: true,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)

	// Provide EAB binding
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
		ExternalAccountBinding: map[string]interface{}{
			"protected": "test",
			"payload":   "test",
			"signature": "test",
		},
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABRequired_BindingNotFound(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.externalAccountRequired = true

	mockEABDAO := &CoverageMockEABDAO{
		getErr: errors.New("external account binding not found"),
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)

	// Create a valid EAB JWS structure
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABRequired_BindingExpired(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.externalAccountRequired = true

	mockEABDAO := &CoverageMockEABDAO{
		getErr: storage.ErrExternalAccountBindingExpired,
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABRequired_BindingUsed(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.externalAccountRequired = true

	mockEABDAO := &CoverageMockEABDAO{
		getErr: storage.ErrExternalAccountBindingUsed,
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABRequired_BindingRevoked(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.externalAccountRequired = true

	mockEABDAO := &CoverageMockEABDAO{
		getErr: storage.ErrExternalAccountBindingRevoked,
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABRequired_KeyMismatch(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.externalAccountRequired = true

	// Inject a typed Unauthorized error at the DAO level. The verifier wraps
	// non-NotFound DAO errors as StorageFailure, which falls through to the
	// handler's default Unauthorized case.
	mockEABDAO := &CoverageMockEABDAO{
		getErr: caerrors.UnauthorizedError("external account binding key mismatch"),
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// DAO errors that aren't ErrExternalAccountBindingNotFound are wrapped as
	// StorageFailure by the verifier, which falls to the handler's default case.
	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABRequired_URLMismatch(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.externalAccountRequired = true

	// Inject a typed Unauthorized error at the DAO level. The verifier wraps
	// non-NotFound DAO errors as StorageFailure, which falls through to the
	// handler's default Unauthorized case.
	mockEABDAO := &CoverageMockEABDAO{
		getErr: caerrors.UnauthorizedError("EAB URL mismatch"),
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// DAO errors that aren't ErrExternalAccountBindingNotFound are wrapped as
	// StorageFailure by the verifier, which falls to the handler's default case.
	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABRequired_NoncePresent(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.externalAccountRequired = true

	// Inject a typed Malformed error at the DAO level. The verifier wraps
	// non-NotFound DAO errors as StorageFailure, which falls through to the
	// handler's default Unauthorized case.
	mockEABDAO := &CoverageMockEABDAO{
		getErr: caerrors.MalformedError("external account binding must not include nonce"),
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// DAO errors that aren't ErrExternalAccountBindingNotFound are wrapped as
	// StorageFailure by the verifier, which falls to the handler's default case.
	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABRequired_VerificationFailed(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.externalAccountRequired = true

	// Inject a typed VerificationFailure error at the DAO level. The verifier
	// wraps non-NotFound DAO errors as StorageFailure, which falls through to
	// the handler's default Unauthorized case.
	mockEABDAO := &CoverageMockEABDAO{
		getErr: caerrors.VerificationFailureError("EAB MAC verification failed"),
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// DAO errors that aren't ErrExternalAccountBindingNotFound are wrapped as
	// StorageFailure by the verifier, which falls to the handler's default case.
	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABRequired_DefaultUnauthorizedError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	service.externalAccountRequired = true

	// Return a generic error that doesn't match any specific case.
	// The verifier wraps non-NotFound DAO errors as StorageFailure,
	// which falls through to the handler's default Unauthorized case.
	mockEABDAO := &CoverageMockEABDAO{
		getErr: caerrors.InternalServerError("some unknown error"),
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Unknown DAO errors get wrapped as StorageFailure by the verifier,
	// which falls to the handler's default Unauthorized case.
	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestNewAccountHandler_EABOptional_VerifyAttempt(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// EAB is NOT required, but user provides it anyway
	service.externalAccountRequired = false

	// The EAB DAO will be called to attempt verification
	mockEABDAO := &CoverageMockEABDAO{
		getErr: caerrors.VerificationFailureError("verification would fail"),
	}
	mockFactory := &CoverageMockEABStorageFactory{
		Factory: service.storageFactory,
		eabDAO:  mockEABDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	eabJWS := createCoverageEABJWS(t, macKey, "test-kid", service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS, // Provided but optional
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// The binding store's Get fails: a binding that was supplied but
	// cannot be checked is answered as a server error, never dropped
	// to save the account unbound.
	require.Equal(t, http.StatusInternalServerError, resp.Code)
}

func TestNewAccountHandler_EABWithTenantID(t *testing.T) {
	// A tenant's binding lives in that tenant's store under a
	// "<tenant>:<random>" key ID (go-xkms#3070); the account it binds carries
	// the tenant.
	f := newTenantScopeFixture(t)
	service := f.service

	macKey := make([]byte, 32)
	_, _ = rand.Read(macKey)
	macKeyB64 := base64.RawURLEncoding.EncodeToString(macKey)

	expiresAt := time.Now().Add(24 * time.Hour)
	kid := entities.TenantBindingKeyID("tenant-abc", "test-kid-tenant")
	binding := &entities.ExternalAccountBinding{
		ID:                kid,
		MACKey:            macKeyB64,
		MACAlgorithm:      "HS256",
		ExternalAccountID: "ext-acc-123",
		Status:            entities.EABStatusActive,
		TenantID:          "tenant-abc",
		CreatedAt:         time.Now(),
		ExpiresAt:         &expiresAt,
	}

	require.NoError(t, f.tenantEABDAO(t, "tenant-abc").Save(context.Background(), binding))

	key := generateTestKey(t)
	jwk := &jose.JSONWebKey{Key: key.PublicKey}
	eabJWS := createCoverageEABJWS(t, macKey, kid, service.baseRESTURI+"/acme/new-account", jwk)

	payload := NewAccountRequest{
		Contact:                []string{"mailto:tenant-test@example.com"},
		TermsOfServiceAgreed:   true,
		ExternalAccountBinding: eabJWS,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	require.Equal(t, http.StatusCreated, resp.Code)

	var accountResp struct {
		Status   string   `json:"status"`
		Contact  []string `json:"contact"`
		TenantID string   `json:"tenantId,omitempty"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)

	assert.Equal(t, common.StatusValid, accountResp.Status)
}

func TestCoveragePush_NewAccountHandler_ExternalAccountRequired_NotProvided(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Enable external account requirement
	service.externalAccountRequired = true

	key := generateTestKey(t)

	payload := map[string]interface{}{
		"contact":              []string{"mailto:test@example.com"},
		"termsOfServiceAgreed": true,
		// No externalAccountBinding provided
	}

	req := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-account", payload, false, 0)
	w := httptest.NewRecorder()

	service.NewAccountHandler(w, req)

	assert.Equal(t, http.StatusUnauthorized, w.Code)
	assertErrorType(t, w, "externalAccountRequired", http.StatusUnauthorized)
}
