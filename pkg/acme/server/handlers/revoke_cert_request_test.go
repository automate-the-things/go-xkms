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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestRevokeCertHandlerAccountNotActive tests RevokeCertHandler with non-active account
func TestRevokeCertHandlerAccountNotActive(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Set account to pending status (not active)
	ctx := context.Background()
	accountDAO, _ := service.storageFactory.AccountDAO()
	account.Status = common.StatusPending
	_ = accountDAO.Save(ctx, account)

	// Create a valid certificate DER
	certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		DNSNames:     []string{"test.example.com"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &certKey.PublicKey, certKey)
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	revokeReq := RevokeCertRequest{
		Certificate: certB64,
		Reason:      0,
	}

	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, revokeReq, true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	// Should return unauthorized for non-active account
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
}

// TestRevokeCertHandlerUnauthorizedDomain tests RevokeCertHandler when account lacks authorization
func TestRevokeCertHandlerUnauthorizedDomain(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	ctx := context.Background()

	// Create a valid certificate with a domain
	certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "unauthorized.example.com"},
		DNSNames:     []string{"unauthorized.example.com"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &certKey.PublicKey, certKey)
	cert, _ := x509.ParseCertificate(certDER)
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Store the certificate in the database
	certDAO, _ := service.storageFactory.CertificateDAO()
	certEntity := &entities.ACMECertificate{
		Serial: cert.SerialNumber.Text(16),
		PEM:    string(encodeCertificatePEM(certDER)),
		Status: common.StatusValid,
	}
	_ = certDAO.Save(ctx, certEntity)

	// Note: We don't create an authorization for this domain

	revokeReq := RevokeCertRequest{
		Certificate: certB64,
		Reason:      0,
	}

	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, revokeReq, true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	// Should return unauthorized because account lacks authorization for the domain
	assert.Equal(t, http.StatusUnauthorized, rr.Code)
}

func TestRevokeCertHandlerInvalidPayload(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Send invalid JSON payload
	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, []byte("not json"), true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestRevokeCertHandlerInvalidCertEncoding(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Send revoke request with invalid base64
	revokeReq := map[string]interface{}{
		"certificate": "!!!not-valid-base64!!!",
		"reason":      1,
	}
	reqBody, _ := json.Marshal(revokeReq)

	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, reqBody, true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestRevokeCertHandlerInvalidCertFormat(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Send revoke request with valid base64 but invalid certificate DER
	revokeReq := map[string]interface{}{
		"certificate": "aGVsbG8gd29ybGQ", // "hello world" in base64 raw URL encoding
		"reason":      1,
	}
	reqBody, _ := json.Marshal(revokeReq)

	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, reqBody, true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestRevokeCertHandlerInvalidReason(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a valid certificate first
	certKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject: pkix.Name{
			CommonName: "test.example.com",
		},
		DNSNames:  []string{"test.example.com"},
		NotBefore: time.Now(),
		NotAfter:  time.Now().Add(24 * time.Hour),
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &certKey.PublicKey, certKey)
	require.NoError(t, err)

	// Encode certificate
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Send revoke request with out-of-range reason
	revokeReq := map[string]interface{}{
		"certificate": certB64,
		"reason":      99, // Invalid reason
	}
	reqBody, _ := json.Marshal(revokeReq)

	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, reqBody, true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

// TestRevokeCertHandlerReasonNegative tests RevokeCertHandler with negative revocation reason
func TestRevokeCertHandlerReasonNegative(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a valid certificate DER
	certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		DNSNames:     []string{"test.example.com"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &certKey.PublicKey, certKey)
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Request with invalid reason (negative)
	revokeReq := RevokeCertRequest{
		Certificate: certB64,
		Reason:      -1,
	}

	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, revokeReq, true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

// TestRevokeCertHandlerReasonTooHigh tests RevokeCertHandler with too high revocation reason
func TestRevokeCertHandlerReasonTooHigh(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a valid certificate DER
	certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(12345),
		Subject:      pkix.Name{CommonName: "test.example.com"},
		DNSNames:     []string{"test.example.com"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &certKey.PublicKey, certKey)
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Request with invalid reason (>10)
	revokeReq := RevokeCertRequest{
		Certificate: certB64,
		Reason:      11,
	}

	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, revokeReq, true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

// TestRevokeCertHandlerDeactivatedAccount tests RevokeCertHandler with deactivated account
func TestRevokeCertHandlerDeactivatedAccount(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Deactivate account
	ctx := context.Background()
	accountDAO, _ := service.storageFactory.AccountDAO()
	account.Status = common.StatusDeactivated
	_ = accountDAO.Save(ctx, account)

	// Try to revoke
	revokeReq := RevokeCertRequest{
		Certificate: "dGVzdA",
		Reason:      0,
	}

	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, revokeReq, true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	// Should return bad request (parseKID fails for deactivated accounts)
	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

// TestRevokeCertHandlerCertNotFound tests RevokeCertHandler when certificate is not in storage
func TestRevokeCertHandlerCertNotFound(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a valid certificate DER but don't store it
	certKey, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	template := &x509.Certificate{
		SerialNumber: big.NewInt(999999), // Serial number not in storage
		Subject:      pkix.Name{CommonName: "unknown.example.com"},
		DNSNames:     []string{"unknown.example.com"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}
	certDER, _ := x509.CreateCertificate(rand.Reader, template, template, &certKey.PublicKey, certKey)
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	revokeReq := RevokeCertRequest{
		Certificate: certB64,
		Reason:      0,
	}

	url := "https://acme.test.example.com/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, revokeReq, true, account.ID)

	rr := httptest.NewRecorder()
	service.RevokeCertHandler(rr, req)

	// Should return error (certificate not found)
	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

// TestRevokeCertHandler_InactiveAccountCov tests RevokeCertHandler when account is not active
func TestRevokeCertHandler_InactiveAccountCov(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Deactivate the account
	ctx := context.Background()
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)

	account.Status = common.StatusDeactivated
	err = accountDAO.Save(ctx, account)
	require.NoError(t, err)

	// Try to revoke a certificate
	revokeRequest := RevokeCertRequest{
		Certificate: base64.RawURLEncoding.EncodeToString([]byte("fake-cert")),
		Reason:      1,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, revokeRequest, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// Should fail because account is deactivated (parseKID will reject)
	assert.Equal(t, http.StatusBadRequest, resp.Code)
}

// TestRevokeCertHandler_InvalidCertEncodingCov tests RevokeCertHandler with invalid base64
func TestRevokeCertHandler_InvalidCertEncodingCov(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	revokeRequest := RevokeCertRequest{
		Certificate: "!!!invalid-base64!!!",
		Reason:      1,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, revokeRequest, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	assert.Equal(t, http.StatusBadRequest, resp.Code)
}

// TestRevokeCertHandler_InvalidReasonCov tests RevokeCertHandler with invalid reason code
func TestRevokeCertHandler_InvalidReasonCov(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a minimal valid-looking DER certificate (just for the encoding check)
	fakeCertDER := []byte{0x30, 0x82, 0x01, 0x00} // Minimal ASN.1 sequence header

	revokeRequest := RevokeCertRequest{
		Certificate: base64.RawURLEncoding.EncodeToString(fakeCertDER),
		Reason:      99, // Invalid reason (valid is 0-10)
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, revokeRequest, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	assert.Equal(t, http.StatusBadRequest, resp.Code)
}

// TestCov92_RevokeCertHandler_InactiveAccountStatus tests the revocation
// handler when the account status is not valid.
func TestCov92_RevokeCertHandler_InactiveAccountStatus(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	ctx := context.Background()
	account.Status = common.StatusRevoked
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)
	err = accountDAO.Save(ctx, account)
	require.NoError(t, err)

	_, x509Cert := createTestCertificateWithSerial(t, service, key)

	certB64 := base64.RawURLEncoding.EncodeToString(x509Cert.Raw)

	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
}

// TestCov92_RevokeCertHandler_CNAlreadyInDNSNames tests the code path
// where the certificate's CN is already present in DNSNames (no duplicate).
func TestCov92_RevokeCertHandler_CNAlreadyInDNSNames(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	ctx := context.Background()

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	domain := "test.example.com"
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: domain,
		},
		DNSNames:              []string{domain},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey, key.PrivateKey)
	require.NoError(t, err)

	x509Cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	acmeCert := &entities.ACMECertificate{
		Serial:    serialNumber.Text(16),
		PEM:       string(encodeCertificatePEM(certDER)),
		Status:    common.StatusValid,
		IssuedAt:  time.Now(),
		ExpiresAt: time.Now().Add(365 * 24 * time.Hour),
	}
	err = certificateDAO.Save(ctx, acmeCert)
	require.NoError(t, err)

	authzDAO, err := service.storageFactory.AuthorizationDAO(account.ID)
	require.NoError(t, err)

	authz := &entities.ACMEAuthorization{
		ID: serialNumber.Uint64() + 1,
		Identifier: entities.ACMEIdentifier{
			Type:  "dns",
			Value: domain,
		},
		Status:    common.StatusValid,
		Expires:   time.Now().Add(365 * 24 * time.Hour).Format(time.RFC3339),
		AccountID: account.ID,
	}
	err = authzDAO.Save(ctx, authz)
	require.NoError(t, err)

	certB64 := base64.RawURLEncoding.EncodeToString(x509Cert.Raw)
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonUnspecified,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	require.Equal(t, http.StatusOK, resp.Code)
}

// TestCov92_RevokeCertHandler_AuthzDAOCreationError tests the revocation
// handler when authorization DAO creation fails.
func TestCov92_RevokeCertHandler_AuthzDAOCreationError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	_, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

	certB64 := base64.RawURLEncoding.EncodeToString(x509Cert.Raw)
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	// Replace factory with one that fails AuthzDAO creation
	mockFactory := &MockStorageFactory92AuthzFail{
		realFactory:  service.storageFactory,
		failAuthzDAO: true,
	}
	service.storageFactory = mockFactory

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

// TestCov92_RevokeCertHandler_CertDAOCreationError tests the revocation
// handler when certificate DAO creation fails.
func TestCov92_RevokeCertHandler_CertDAOCreationError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	_, x509Cert := createTestCertificateWithSerial(t, service, key)

	certB64 := base64.RawURLEncoding.EncodeToString(x509Cert.Raw)
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	// Replace factory with one that fails CertDAO creation
	mockFactory := &MockStorageFactory92CertFail{
		realFactory: service.storageFactory,
		failCertDAO: true,
	}
	service.storageFactory = mockFactory

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

// MockStorageFactory92CertFail wraps factory that fails CertificateDAO.
type MockStorageFactory92CertFail struct {
	realFactory storage.Factory
	failCertDAO bool
}

func (m *MockStorageFactory92CertFail) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	return m.realFactory.OrderDAO(accountID)
}

func (m *MockStorageFactory92CertFail) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	if m.failCertDAO {
		return nil, caerrors.StorageFailureError("mock cert DAO failure")
	}
	return m.realFactory.CertificateDAO()
}

func (m *MockStorageFactory92CertFail) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	return m.realFactory.AccountDAO()
}

func (m *MockStorageFactory92CertFail) NonceDAO() (qrdbsdk.GenericDAO[*entities.ACMENonce], error) {
	return m.realFactory.NonceDAO()
}

func (m *MockStorageFactory92CertFail) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	return m.realFactory.AuthorizationDAO(accountID)
}

func (m *MockStorageFactory92CertFail) ChallengeDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return m.realFactory.ChallengeDAO(accountID)
}

func (m *MockStorageFactory92CertFail) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return m.realFactory.ExternalAccountBindingDAO()
}

// TestCov92_RevokeCertHandler_AuthzForEachPageError tests the revocation handler
// when ForEachPage fails while retrieving authorizations.
func TestCov92_RevokeCertHandler_AuthzForEachPageError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	_, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

	certB64 := base64.RawURLEncoding.EncodeToString(x509Cert.Raw)
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	// Replace factory with one whose AuthzDAO ForEachPage fails
	mockFactory := &MockStorageFactory92AuthzForEachFail{
		realFactory: service.storageFactory,
	}
	service.storageFactory = mockFactory

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

// TestCov92_RevokeCertHandler_CertSaveError tests the revocation handler
// when saving the updated certificate status fails.
func TestCov92_RevokeCertHandler_CertSaveError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	_, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

	certB64 := base64.RawURLEncoding.EncodeToString(x509Cert.Raw)
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	// Replace factory with one whose CertDAO Save fails
	mockFactory := &MockStorageFactory{
		realFactory:     service.storageFactory,
		failCertDAOSave: true,
	}
	service.storageFactory = mockFactory

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

// MockStorageFactory92AuthzForEachFail wraps factory with AuthzDAO whose ForEachPage fails.
type MockStorageFactory92AuthzForEachFail struct {
	realFactory storage.Factory
}

func (m *MockStorageFactory92AuthzForEachFail) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	return m.realFactory.OrderDAO(accountID)
}

func (m *MockStorageFactory92AuthzForEachFail) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	return m.realFactory.CertificateDAO()
}

func (m *MockStorageFactory92AuthzForEachFail) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	return m.realFactory.AccountDAO()
}

func (m *MockStorageFactory92AuthzForEachFail) NonceDAO() (qrdbsdk.GenericDAO[*entities.ACMENonce], error) {
	return m.realFactory.NonceDAO()
}

func (m *MockStorageFactory92AuthzForEachFail) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	dao, err := m.realFactory.AuthorizationDAO(accountID)
	if err != nil {
		return nil, err
	}
	return &MockAuthzDAO92ForEachFail{
		GenericDAO: dao,
	}, nil
}

func (m *MockStorageFactory92AuthzForEachFail) ChallengeDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return m.realFactory.ChallengeDAO(accountID)
}

func (m *MockStorageFactory92AuthzForEachFail) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return m.realFactory.ExternalAccountBindingDAO()
}

// MockAuthzDAO92ForEachFail wraps DAO whose ForEachPage fails.
type MockAuthzDAO92ForEachFail struct {
	qrdbsdk.GenericDAO[*entities.ACMEAuthorization]
}

func (m *MockAuthzDAO92ForEachFail) ForEachPage(ctx context.Context, query qrdbsdk.PageQuery, fn qrdbsdk.PagerFunc[*entities.ACMEAuthorization]) error {
	return caerrors.StorageFailureError("mock authz ForEachPage error")
}

func TestRevokeCertHandler_DeactivatedAccount_92(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)

	ctx := context.Background()
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)
	account.Status = common.StatusDeactivated
	err = accountDAO.Save(ctx, account)
	require.NoError(t, err)

	url := fmt.Sprintf("%s/acme/revoke-cert", service.baseRESTURI)
	req := createJWSRequest(t, service, testKey, url, json.RawMessage(`{}`), true, account.ID)
	rr := httptest.NewRecorder()

	service.RevokeCertHandler(rr, req)
	assert.NotEqual(t, http.StatusOK, rr.Code)
}
