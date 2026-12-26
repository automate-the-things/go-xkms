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
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/go-jose/go-jose/v4"
	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/metrics"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/prometheus/client_golang/prometheus/testutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// createTestCertificateWithSerial creates and saves a test certificate with a specific serial number
func createTestCertificateWithSerial(t *testing.T, service *RestService, accountKey *TestKey) (*entities.ACMECertificate, *x509.Certificate) {
	ctx := context.Background()

	// Generate a real certificate for testing
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "test.example.com",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// Self-sign for testing
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, accountKey.PublicKey, accountKey.PrivateKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	// Get certificate DAO
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	// Create ACME certificate entity. PEM mirrors the certificate the "CA"
	// just issued: revocation now requires the submitted certificate to
	// byte-match the stored PEM record (see RevokeCertHandler), so a test
	// fixture with an empty PEM would make every revocation attempt fail as
	// an unauthorized mismatch regardless of what the test intends to check.
	acmeCert := &entities.ACMECertificate{
		Serial:    serialNumber.Text(16),
		CertURL:   "",
		PEM:       string(encodeCertificatePEM(certDER)),
		IssuedAt:  time.Now(),
		Status:    common.StatusValid,
		ExpiresAt: time.Now().Add(365 * 24 * time.Hour),
	}

	// Save certificate
	err = certificateDAO.Save(ctx, acmeCert)
	require.NoError(t, err)

	return acmeCert, cert
}

// createTestCertificateWithAuthorization creates a test certificate AND the required authorization
// to satisfy RFC 8555 Section 7.6 revocation authorization requirements
func createTestCertificateWithAuthorization(t *testing.T, service *RestService, accountKey *TestKey, accountID uint64) (*entities.ACMECertificate, *x509.Certificate) {
	ctx := context.Background()

	// Generate a real certificate for testing
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	domain := "test.example.com"
	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: domain,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// Self-sign for testing
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, accountKey.PublicKey, accountKey.PrivateKey)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	// Get certificate DAO
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	// Create ACME certificate entity with the stored PEM matching the
	// certificate under test (see createTestCertificateWithSerial for why).
	acmeCert := &entities.ACMECertificate{
		Serial:    serialNumber.Text(16),
		CertURL:   "",
		PEM:       string(encodeCertificatePEM(certDER)),
		IssuedAt:  time.Now(),
		Status:    common.StatusValid,
		ExpiresAt: time.Now().Add(365 * 24 * time.Hour),
	}

	// Save certificate
	err = certificateDAO.Save(ctx, acmeCert)
	require.NoError(t, err)

	// Create valid authorization for the domain (RFC 8555 Section 7.6 requirement)
	authzDAO, err := service.storageFactory.AuthorizationDAO(accountID)
	require.NoError(t, err)

	authz := &entities.ACMEAuthorization{
		ID: serialNumber.Uint64() + 1, // Use a different ID than the cert
		Identifier: entities.ACMEIdentifier{
			Type:  "dns",
			Value: domain,
		},
		Status:    common.StatusValid,
		Expires:   time.Now().Add(365 * 24 * time.Hour).Format(time.RFC3339),
		AccountID: accountID,
	}

	err = authzDAO.Save(ctx, authz)
	require.NoError(t, err)

	return acmeCert, cert
}

func TestRevokeCertHandler_Success(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a test certificate with authorization
	acmeCert, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

	// Encode certificate to base64url
	certDER := x509Cert.Raw
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Create revoke request with valid reason
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)

	// Verify certificate status was updated
	ctx := context.Background()
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	updatedCert, err := certificateDAO.Get(ctx, acmeCert.EntityID())
	require.NoError(t, err)
	assert.Equal(t, common.StatusRevoked, updatedCert.Status)
}

func TestRevokeCertHandler_SuccessWithoutReason(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a test certificate with authorization
	acmeCert, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

	// Encode certificate to base64url
	certDER := x509Cert.Raw
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Create revoke request without reason (defaults to unspecified)
	payload := RevokeCertRequest{
		Certificate: certB64,
		// Reason omitted - should default to 0 (unspecified)
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)

	// Verify certificate status was updated
	ctx := context.Background()
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	updatedCert, err := certificateDAO.Get(ctx, acmeCert.EntityID())
	require.NoError(t, err)
	assert.Equal(t, common.StatusRevoked, updatedCert.Status)
}

func TestRevokeCertHandler_AllValidReasons(t *testing.T) {
	validReasons := []int{
		RevocationReasonUnspecified,
		RevocationReasonKeyCompromise,
		RevocationReasonCACertCompromise,
		RevocationReasonAffiliationChanged,
		RevocationReasonSuperseded,
		RevocationReasonCessationOfOperation,
		RevocationReasonCertificateHold,
	}

	for _, reason := range validReasons {
		t.Run(reasonToString(reason), func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()

			key := generateTestKey(t)
			account := createTestAccount(t, service, key)

			// Create a test certificate with authorization
			acmeCert, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

			// Encode certificate to base64url
			certDER := x509Cert.Raw
			certB64 := base64.RawURLEncoding.EncodeToString(certDER)

			// Create revoke request with specific reason
			payload := RevokeCertRequest{
				Certificate: certB64,
				Reason:      reason,
			}

			url := service.baseRESTURI + "/acme/revoke-cert"
			req := createJWSRequest(t, service, key, url, payload, true, account.ID)

			// Execute request
			resp := httptest.NewRecorder()
			service.RevokeCertHandler(resp, req)

			// Verify response
			require.Equal(t, http.StatusOK, resp.Code)

			// Verify certificate status was updated
			ctx := context.Background()
			certificateDAO, err := service.storageFactory.CertificateDAO()
			require.NoError(t, err)

			updatedCert, err := certificateDAO.Get(ctx, acmeCert.EntityID())
			require.NoError(t, err)
			assert.Equal(t, common.StatusRevoked, updatedCert.Status)
		})
	}
}

func TestRevokeCertHandler_InvalidCertificateEncoding(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create revoke request with invalid base64 encoding
	payload := RevokeCertRequest{
		Certificate: "not-valid-base64!!!", // Invalid base64
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// Should return 400 Bad Request
	require.Equal(t, http.StatusBadRequest, resp.Code)
	assert.Contains(t, resp.Body.String(), "Invalid certificate encoding")
}

func TestRevokeCertHandler_InvalidCertificateFormat(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create revoke request with invalid certificate data (valid base64 but not a valid certificate)
	invalidCertData := []byte("this is not a valid certificate")
	certB64 := base64.RawURLEncoding.EncodeToString(invalidCertData)

	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// Should return 400 Bad Request
	require.Equal(t, http.StatusBadRequest, resp.Code)
	assert.Contains(t, resp.Body.String(), "Invalid certificate format")
}

func TestRevokeCertHandler_CertificateNotFound(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a certificate but don't save it to the database
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName: "test.example.com",
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	// Self-sign for testing
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey, key.PrivateKey)
	require.NoError(t, err)

	// Encode certificate to base64url
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Create revoke request
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// Should return malformed error
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestRevokeCertHandler_InvalidRevocationReason(t *testing.T) {
	invalidReasons := []int{-1, 7, 11, 100, -100}

	for _, reason := range invalidReasons {
		t.Run(reasonToString(reason), func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()

			key := generateTestKey(t)
			account := createTestAccount(t, service, key)

			// Create a test certificate
			_, x509Cert := createTestCertificateWithSerial(t, service, key)

			// Encode certificate to base64url
			certDER := x509Cert.Raw
			certB64 := base64.RawURLEncoding.EncodeToString(certDER)

			// Create revoke request with invalid reason
			payload := RevokeCertRequest{
				Certificate: certB64,
				Reason:      reason,
			}

			url := service.baseRESTURI + "/acme/revoke-cert"
			req := createJWSRequest(t, service, key, url, payload, true, account.ID)

			// Execute request
			resp := httptest.NewRecorder()
			service.RevokeCertHandler(resp, req)

			// RFC 8555 §7.6: badRevocationReason, 400 Bad Request
			assertErrorType(t, resp, common.ErrTypeBadRevocationReason, http.StatusBadRequest)
		})
	}
}

func TestRevokeCertHandler_AlreadyRevokedCertificate(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a test certificate with authorization
	acmeCert, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

	// Encode certificate to base64url
	certDER := x509Cert.Raw
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Create revoke request
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// First revocation
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)
	require.Equal(t, http.StatusOK, resp.Code)

	// Verify first revocation succeeded
	ctx := context.Background()
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)

	updatedCert, err := certificateDAO.Get(ctx, acmeCert.EntityID())
	require.NoError(t, err)
	assert.Equal(t, common.StatusRevoked, updatedCert.Status)

	// Try to revoke again
	req2 := createJWSRequest(t, service, key, url, payload, true, account.ID)
	resp2 := httptest.NewRecorder()
	service.RevokeCertHandler(resp2, req2)

	// Second revocation should also succeed (idempotent)
	// RFC 8555 doesn't specify error behavior for already-revoked certs
	// The implementation just updates the status again, which is harmless
	require.Equal(t, http.StatusOK, resp2.Code)
}

func TestRevokeCertHandler_MalformedJWS(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createInvalidJWSRequest(t, url)

	// Execute request
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// Should return malformed error
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestRevokeCertHandler_InvalidMethod_GET(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a test certificate
	_, x509Cert := createTestCertificateWithSerial(t, service, key)

	// Encode certificate to base64url
	certDER := x509Cert.Raw
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Create revoke request
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Change method to GET
	req.Method = http.MethodGet

	// Execute request
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// The handler doesn't explicitly check method, so parseKID will be called
	// For GET requests with JWS body, it may succeed or fail depending on implementation
	// This test verifies the handler doesn't crash with GET
	require.NotEqual(t, http.StatusInternalServerError, resp.Code)
}

func TestRevokeCertHandler_EmptyCertificate(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create revoke request with empty certificate
	payload := RevokeCertRequest{
		Certificate: "",
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// Should return 400 Bad Request for empty certificate
	require.Equal(t, http.StatusBadRequest, resp.Code)
}

func TestRevokeCertHandler_BoundaryReasons(t *testing.T) {
	boundaryReasons := []struct {
		reason int
		valid  bool
	}{
		{0, true},  // Minimum valid reason
		{10, true}, // Maximum valid reason
		{5, true},  // Middle valid reason
	}

	for _, tc := range boundaryReasons {
		t.Run(reasonToString(tc.reason), func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()

			key := generateTestKey(t)
			account := createTestAccount(t, service, key)

			// Create a test certificate with authorization
			_, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

			// Encode certificate to base64url
			certDER := x509Cert.Raw
			certB64 := base64.RawURLEncoding.EncodeToString(certDER)

			// Create revoke request
			payload := RevokeCertRequest{
				Certificate: certB64,
				Reason:      tc.reason,
			}

			url := service.baseRESTURI + "/acme/revoke-cert"
			req := createJWSRequest(t, service, key, url, payload, true, account.ID)

			// Execute request
			resp := httptest.NewRecorder()
			service.RevokeCertHandler(resp, req)

			if tc.valid {
				require.Equal(t, http.StatusOK, resp.Code)
			} else {
				require.Equal(t, http.StatusBadRequest, resp.Code)
			}
		})
	}
}

func TestRevokeCertHandler_UnauthorizedRevocation(t *testing.T) {
	// This test verifies RFC 8555 Section 7.6 authorization checks
	// A certificate created WITHOUT a valid authorization should be rejected
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create a certificate WITHOUT authorization (using the old helper)
	_, x509Cert := createTestCertificateWithSerial(t, service, key)

	// Encode certificate to base64url
	certDER := x509Cert.Raw
	certB64 := base64.RawURLEncoding.EncodeToString(certDER)

	// Create revoke request
	payload := RevokeCertRequest{
		Certificate: certB64,
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	// Should return 401 Unauthorized because no authorization exists
	require.Equal(t, http.StatusUnauthorized, resp.Code)
	assert.Contains(t, resp.Body.String(), "unauthorized")
}

// mockRevokeCA wraps MockCA to observe and control RevokeCert behavior for
// regression tests covering H2 (CA revocation must actually be invoked).
type mockRevokeCA struct {
	MockCA
	revokeCertCalled bool
	revokeCertCert   *x509.Certificate
	revokeCertOpts   ca.RevokeOptions
	revokeCertErr    error
}

func (m *mockRevokeCA) RevokeCert(_ context.Context, cert *x509.Certificate, opts ca.RevokeOptions) error {
	m.revokeCertCalled = true
	m.revokeCertCert = cert
	m.revokeCertOpts = opts
	return m.revokeCertErr
}

// TestRevokeCertHandler_ForgedCertificateWithVictimSerial verifies H1: a
// self-signed certificate forged with a victim's serial number, carrying no
// authorized identifiers of its own, must not be able to revoke the
// victim's certificate merely because the serial numbers collide.
func TestRevokeCertHandler_ForgedCertificateWithVictimSerial(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	victimKey := generateTestKey(t)
	victimAccount := createTestAccount(t, service, victimKey)

	// The victim's real, issued certificate with a valid authorization.
	acmeCert, victimCert := createTestCertificateWithAuthorization(t, service, victimKey, victimAccount.ID)

	// The attacker has its own account and crafts a self-signed certificate
	// that reuses the victim's serial number. It carries no CN/SAN, so it
	// would previously satisfy the buggy "authorize from submitted cert"
	// logic (empty domain list => nothing to check).
	attackerKey := generateTestKey(t)
	attackerAccount := createTestAccount(t, service, attackerKey)

	forgedTemplate := &x509.Certificate{
		SerialNumber:          victimCert.SerialNumber,
		Subject:               pkix.Name{},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	forgedDER, err := x509.CreateCertificate(rand.Reader, forgedTemplate, forgedTemplate,
		attackerKey.PublicKey, attackerKey.PrivateKey)
	require.NoError(t, err)

	payload := RevokeCertRequest{
		Certificate: base64.RawURLEncoding.EncodeToString(forgedDER),
		Reason:      RevocationReasonKeyCompromise,
	}

	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, attackerKey, url, payload, true, attackerAccount.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	require.Equal(t, http.StatusUnauthorized, resp.Code)

	// The victim's stored certificate must remain untouched.
	ctx := context.Background()
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	stored, err := certificateDAO.Get(ctx, acmeCert.EntityID())
	require.NoError(t, err)
	assert.Equal(t, common.StatusValid, stored.Status)
}

// TestRevokeCertHandler_StoredCertificateWithNoIdentifiers verifies H1's
// "require at least one identity" rule: a stored certificate with neither a
// CommonName nor DNS SANs has nothing to authorize revocation against and
// must be rejected even though the submitted certificate byte-matches.
func TestRevokeCertHandler_StoredCertificateWithNoIdentifiers(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)

	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{}, // No CommonName
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey, key.PrivateKey)
	require.NoError(t, err)

	ctx := context.Background()
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	acmeCert := &entities.ACMECertificate{
		Serial:    serialNumber.Text(16),
		PEM:       string(encodeCertificatePEM(certDER)),
		IssuedAt:  time.Now(),
		Status:    common.StatusValid,
		ExpiresAt: time.Now().Add(365 * 24 * time.Hour),
	}
	require.NoError(t, certificateDAO.Save(ctx, acmeCert))

	payload := RevokeCertRequest{
		Certificate: base64.RawURLEncoding.EncodeToString(certDER),
		Reason:      RevocationReasonKeyCompromise,
	}
	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	require.Equal(t, http.StatusUnauthorized, resp.Code)
}

// TestRevokeCertHandler_InvokesCARevocation verifies H2: revoking a
// certificate through the ACME endpoint must call the canonical CA
// revocation entry point (ca.RevokeCert), not just flip the ACME DAO's
// status field.
func TestRevokeCertHandler_InvokesCARevocation(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	mockCA := &mockRevokeCA{}
	service.ca = mockCA

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	acmeCert, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

	payload := RevokeCertRequest{
		Certificate: base64.RawURLEncoding.EncodeToString(x509Cert.Raw),
		Reason:      RevocationReasonKeyCompromise,
	}
	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	require.Equal(t, http.StatusOK, resp.Code)
	require.True(t, mockCA.revokeCertCalled, "RevokeCertHandler must call the CA's RevokeCert")
	assert.Equal(t, x509Cert.SerialNumber, mockCA.revokeCertCert.SerialNumber)
	assert.Equal(t, RevocationReasonKeyCompromise, mockCA.revokeCertOpts.Reason)

	ctx := context.Background()
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	stored, err := certificateDAO.Get(ctx, acmeCert.EntityID())
	require.NoError(t, err)
	assert.Equal(t, common.StatusRevoked, stored.Status)
}

// TestRevokeCertHandler_CARevocationFailureBlocksACMERecord verifies that
// when the canonical CA revocation fails for a reason other than "already
// revoked", the ACME record is not updated to "revoked": the two stores
// must not be allowed to disagree about whether the certificate is actually
// revoked.
func TestRevokeCertHandler_CARevocationFailureBlocksACMERecord(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	mockCA := &mockRevokeCA{revokeCertErr: caerrors.InternalServerError("hardware key store unavailable")}
	service.ca = mockCA

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	acmeCert, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

	payload := RevokeCertRequest{
		Certificate: base64.RawURLEncoding.EncodeToString(x509Cert.Raw),
		Reason:      RevocationReasonKeyCompromise,
	}
	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)

	ctx := context.Background()
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	stored, err := certificateDAO.Get(ctx, acmeCert.EntityID())
	require.NoError(t, err)
	assert.Equal(t, common.StatusValid, stored.Status)
}

// TestRevokeCertHandler_CAAlreadyRevokedIsSuccess verifies that a CA
// reporting ca.ErrAlreadyRevoked is treated as a successful revocation: the
// desired end state already holds, so the ACME record still moves to
// "revoked" rather than surfacing an error to the client.
func TestRevokeCertHandler_CAAlreadyRevokedIsSuccess(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	mockCA := &mockRevokeCA{revokeCertErr: ca.ErrAlreadyRevoked}
	service.ca = mockCA

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	acmeCert, x509Cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

	payload := RevokeCertRequest{
		Certificate: base64.RawURLEncoding.EncodeToString(x509Cert.Raw),
		Reason:      RevocationReasonKeyCompromise,
	}
	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	require.Equal(t, http.StatusOK, resp.Code)

	ctx := context.Background()
	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	stored, err := certificateDAO.Get(ctx, acmeCert.EntityID())
	require.NoError(t, err)
	assert.Equal(t, common.StatusRevoked, stored.Status)
}

// TestRevokeCertHandler_HashCollisionRefuses verifies that when the DAO row
// a requested serial's EntityID hashes to (entities.StringToEntityID, a
// 64-bit FNV-1a hash) actually holds a DIFFERENT certificate - simulating a
// genuine hash collision, which this test substitutes directly since one
// cannot be manufactured cheaply - RevokeCertHandler refuses with "not
// found" and never calls the CA to revoke the wrong certificate.
func TestRevokeCertHandler_HashCollisionRefuses(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	mockCA := &mockRevokeCA{}
	service.ca = mockCA

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// The certificate the client is trying to revoke.
	serialNumber, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	template := &x509.Certificate{
		SerialNumber:          serialNumber,
		Subject:               pkix.Name{CommonName: "victim.example.com"},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.PublicKey, key.PrivateKey)
	require.NoError(t, err)

	// The row this serial's EntityID hashes to belongs to a DIFFERENT
	// certificate.
	otherCert := &entities.ACMECertificate{
		Serial: "deadbeef",
		PEM:    string(encodeCertificatePEM([]byte("not-the-requested-cert"))),
		Status: common.StatusValid,
	}
	service.storageFactory = &collidingCertificateFactory{
		Factory:   service.storageFactory,
		otherCert: otherCert,
	}

	payload := RevokeCertRequest{
		Certificate: base64.RawURLEncoding.EncodeToString(certDER),
		Reason:      RevocationReasonKeyCompromise,
	}
	url := service.baseRESTURI + "/acme/revoke-cert"
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
	assert.False(t, mockCA.revokeCertCalled, "CA RevokeCert must never be called on a storage row collision")
	assert.NotEqual(t, common.StatusRevoked, otherCert.Status, "the other certificate must never be revoked either")
}

// revocationJWS describes one request to /revoke-cert for the tests of the
// certificate-key path (RFC 8555 Section 7.6), which must be able to send
// header combinations and key types createJWSRequest cannot.
type revocationJWS struct {
	algorithm jose.SignatureAlgorithm
	key       crypto.Signer
	noJWK     bool   // leave the "jwk" header out
	headerJWK any    // sent as "jwk" in place of the signing key's public part
	kid       string // sent as "kid" when not empty
	url       string // the "url" header; the request always goes to /revoke-cert
	nonce     string // a fresh one when empty
	payload   RevokeCertRequest
}

// request signs the described JWS and wraps it in a POST to /revoke-cert.
func (j revocationJWS) request(t *testing.T, service *RestService) *http.Request {
	t.Helper()

	target := service.baseRESTURI + "/acme/revoke-cert"
	if j.url == "" {
		j.url = target
	}
	if j.nonce == "" {
		nonce, err := service.GetNonceService().Generate()
		require.NoError(t, err)
		j.nonce = nonce
	}

	opts := &jose.SignerOptions{
		NonceSource:  &staticNonceSource{nonce: j.nonce},
		EmbedJWK:     !j.noJWK && j.headerJWK == nil,
		ExtraHeaders: map[jose.HeaderKey]any{"url": j.url},
	}
	if j.headerJWK != nil {
		opts.ExtraHeaders["jwk"] = j.headerJWK
	}
	if j.kid != "" {
		opts.ExtraHeaders["kid"] = j.kid
	}
	signer, err := jose.NewSigner(jose.SigningKey{Algorithm: j.algorithm, Key: j.key}, opts)
	require.NoError(t, err)

	payload, err := json.Marshal(j.payload)
	require.NoError(t, err)
	jws, err := signer.Sign(payload)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, target, strings.NewReader(jws.FullSerialize()))
	req.Header.Set("Content-Type", "application/jose+json")
	return req
}

// selfSignedCertificate creates a certificate for key that names no
// identifier, so no account could ever be authorized to revoke it.
func selfSignedCertificate(t *testing.T, key crypto.Signer, serial *big.Int) *x509.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber:          serial,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		BasicConstraintsValid: true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

// storeCertificateForKey saves the record of a certificate issued for key.
func storeCertificateForKey(t *testing.T, service *RestService, key crypto.Signer) (*entities.ACMECertificate, *x509.Certificate) {
	t.Helper()

	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	require.NoError(t, err)
	cert := selfSignedCertificate(t, key, serial)

	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	record := &entities.ACMECertificate{
		Serial:    serial.Text(16),
		PEM:       string(encodeCertificatePEM(cert.Raw)),
		IssuedAt:  time.Now(),
		Status:    common.StatusValid,
		ExpiresAt: cert.NotAfter,
	}
	require.NoError(t, certificateDAO.Save(context.Background(), record))
	return record, cert
}

// revokePayload asks for the revocation of cert with a reason that is not the
// zero value, so a lost reason shows.
func revokePayload(cert *x509.Certificate) RevokeCertRequest {
	return RevokeCertRequest{
		Certificate: base64.RawURLEncoding.EncodeToString(cert.Raw),
		Reason:      RevocationReasonSuperseded,
	}
}

// requireCertificateStatus checks the status stored for record.
func requireCertificateStatus(t *testing.T, service *RestService, record *entities.ACMECertificate, want string) {
	t.Helper()

	certificateDAO, err := service.storageFactory.CertificateDAO()
	require.NoError(t, err)
	stored, err := certificateDAO.Get(context.Background(), record.EntityID())
	require.NoError(t, err)
	require.Equal(t, want, stored.Status)
}

// TestRevokeCertHandler_CertificateKey proves RFC 8555 Section 7.6: a request
// signed by the certificate's own key, carrying it as "jwk", revokes the
// certificate without an account and without authorizations.
func TestRevokeCertHandler_CertificateKey(t *testing.T) {
	ecdsaKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	require.NoError(t, err)

	tests := []struct {
		name      string
		algorithm jose.SignatureAlgorithm
		key       crypto.Signer
	}{
		{"ECDSA", jose.ES256, ecdsaKey},
		{"RSA", jose.RS256, rsaKey},
		{"Ed25519", jose.EdDSA, ed25519Key},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()
			mockCA := &mockRevokeCA{}
			service.ca = mockCA
			record, cert := storeCertificateForKey(t, service, tt.key)
			before := testutil.ToFloat64(metrics.GetCertificatesRevokedTotal())

			req := revocationJWS{algorithm: tt.algorithm, key: tt.key, payload: revokePayload(cert)}.request(t, service)
			resp := httptest.NewRecorder()
			service.RevokeCertHandler(resp, req)

			require.Equal(t, http.StatusOK, resp.Code, "body: %s", resp.Body.String())
			require.True(t, mockCA.revokeCertCalled)
			assert.Equal(t, cert.Raw, mockCA.revokeCertCert.Raw)
			assert.Equal(t, RevocationReasonSuperseded, mockCA.revokeCertOpts.Reason)
			requireCertificateStatus(t, service, record, common.StatusRevoked)
			assert.Equal(t, before+1, testutil.ToFloat64(metrics.GetCertificatesRevokedTotal()))
		})
	}
}

// TestRevokeCertHandler_CertificateKeyThroughRouter sends the request through
// the middleware the ACME listeners mount in front of the handler: the tenant
// middleware must leave the body and the nonce of a kid-less request alone.
func TestRevokeCertHandler_CertificateKeyThroughRouter(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	router := mux.NewRouter()
	acmeRouter := router.PathPrefix("/acme").Subrouter()
	metrics.Mount(acmeRouter)
	acmeRouter.Use(server.RequestBodyMiddleware)
	acmeRouter.Use(service.TenantAuthMiddleware)
	acmeRouter.HandleFunc("/revoke-cert", service.RevokeCertHandler).Methods(http.MethodPost)

	key := generateTestKey(t)
	record, cert := storeCertificateForKey(t, service, key.PrivateKey)

	resp := httptest.NewRecorder()
	router.ServeHTTP(resp, revocationJWS{
		algorithm: jose.ES256, key: key.PrivateKey, payload: revokePayload(cert),
	}.request(t, service))

	require.Equal(t, http.StatusOK, resp.Code, "body: %s", resp.Body.String())
	requireCertificateStatus(t, service, record, common.StatusRevoked)
}

// TestRevokeCertHandler_CertificateKeyRefusals covers every request on the
// certificate-key path that must not revoke anything.
func TestRevokeCertHandler_CertificateKeyRefusals(t *testing.T) {
	certKey := generateTestKey(t).PrivateKey
	otherKey := generateTestKey(t).PrivateKey

	tests := []struct {
		name       string
		build      func(t *testing.T, service *RestService, cert *x509.Certificate) revocationJWS
		wantType   string
		wantStatus int
	}{
		{
			name: "account key sent as jwk",
			build: func(t *testing.T, service *RestService, cert *x509.Certificate) revocationJWS {
				accountKey := generateTestKey(t)
				createTestAccount(t, service, accountKey)
				return revocationJWS{key: accountKey.PrivateKey, payload: revokePayload(cert)}
			},
			wantType:   common.ErrTypeUnauthorized,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "forged certificate signed with its own key",
			build: func(t *testing.T, _ *RestService, cert *x509.Certificate) revocationJWS {
				forged := selfSignedCertificate(t, otherKey, cert.SerialNumber)
				return revocationJWS{key: otherKey, payload: revokePayload(forged)}
			},
			wantType:   common.ErrTypeUnauthorized,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "forged certificate signed with the stored certificate's key",
			build: func(t *testing.T, _ *RestService, cert *x509.Certificate) revocationJWS {
				forged := selfSignedCertificate(t, otherKey, cert.SerialNumber)
				return revocationJWS{key: certKey, payload: revokePayload(forged)}
			},
			wantType:   common.ErrTypeUnauthorized,
			wantStatus: http.StatusUnauthorized,
		},
		{
			name: "signature by another key than the jwk",
			build: func(_ *testing.T, _ *RestService, cert *x509.Certificate) revocationJWS {
				return revocationJWS{
					key:       otherKey,
					headerJWK: jose.JSONWebKey{Key: certKey.Public()},
					payload:   revokePayload(cert),
				}
			},
			wantType:   common.ErrTypeMalformedError,
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "private jwk",
			build: func(_ *testing.T, _ *RestService, cert *x509.Certificate) revocationJWS {
				return revocationJWS{
					key:       certKey,
					headerJWK: jose.JSONWebKey{Key: certKey},
					payload:   revokePayload(cert),
				}
			},
			wantType:   common.ErrTypeMalformedError,
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "symmetric jwk",
			build: func(_ *testing.T, _ *RestService, cert *x509.Certificate) revocationJWS {
				return revocationJWS{
					key:       certKey,
					headerJWK: jose.JSONWebKey{Key: []byte("shared secret")},
					payload:   revokePayload(cert),
				}
			},
			wantType:   common.ErrTypeMalformedError,
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "used nonce",
			build: func(t *testing.T, service *RestService, cert *x509.Certificate) revocationJWS {
				nonce, err := service.GetNonceService().Generate()
				require.NoError(t, err)
				require.NoError(t, service.redeemNonce(nonce))
				return revocationJWS{key: certKey, nonce: nonce, payload: revokePayload(cert)}
			},
			wantType:   common.ErrTypeBadNonce,
			wantStatus: http.StatusBadRequest,
		},
		{
			name: "url of another endpoint",
			build: func(_ *testing.T, service *RestService, cert *x509.Certificate) revocationJWS {
				return revocationJWS{
					key:     certKey,
					url:     service.baseRESTURI + "/acme/new-account",
					payload: revokePayload(cert),
				}
			},
			wantType:   common.ErrTypeMalformedError,
			wantStatus: http.StatusBadRequest,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()
			mockCA := &mockRevokeCA{}
			service.ca = mockCA
			record, cert := storeCertificateForKey(t, service, certKey)

			jws := tt.build(t, service, cert)
			jws.algorithm = jose.ES256
			resp := httptest.NewRecorder()
			service.RevokeCertHandler(resp, jws.request(t, service))

			assertErrorType(t, resp, tt.wantType, tt.wantStatus)
			assert.False(t, mockCA.revokeCertCalled, "a refused request must not reach the CA")
			requireCertificateStatus(t, service, record, common.StatusValid)
		})
	}
}

// TestRevokeCertHandler_AmbiguousKeyHeader proves that a request naming its
// key twice, or not at all, is refused before its nonce is taken.
func TestRevokeCertHandler_AmbiguousKeyHeader(t *testing.T) {
	for _, both := range []bool{true, false} {
		t.Run(fmt.Sprintf("both=%t", both), func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()
			key := generateTestKey(t)
			account := createTestAccount(t, service, key)
			record, cert := storeCertificateForKey(t, service, key.PrivateKey)
			nonce, err := service.GetNonceService().Generate()
			require.NoError(t, err)

			jws := revocationJWS{
				algorithm: jose.ES256, key: key.PrivateKey, noJWK: !both, nonce: nonce, payload: revokePayload(cert),
			}
			if both {
				jws.kid = account.URL
			}
			resp := httptest.NewRecorder()
			service.RevokeCertHandler(resp, jws.request(t, service))

			assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
			requireCertificateStatus(t, service, record, common.StatusValid)
			assert.NoError(t, service.redeemNonce(nonce), "the refused request must not take the nonce")
		})
	}
}

// TestRevokeCertHandler_CertificateKeyAudit proves that the trail tells a
// revocation by the certificate's key from one by an account, and records a
// refused key.
func TestRevokeCertHandler_CertificateKeyAudit(t *testing.T) {
	trail := newAuditTrail(t, config.ACMEAuditConfig{})
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.SetAuditLogger(trail.logger)

	key := generateTestKey(t)
	otherKey := generateTestKey(t)
	_, cert := storeCertificateForKey(t, service, key.PrivateKey)

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, revocationJWS{
		algorithm: jose.ES256, key: otherKey.PrivateKey, payload: revokePayload(cert),
	}.request(t, service))
	require.Equal(t, http.StatusUnauthorized, resp.Code)

	refusals := trail.expectEvents(t, "event_type="+string(audit.EventAuthorizationFailed), 1)
	require.Len(t, refusals.Items, 1)
	refused := refusals.Items[0]
	assert.Equal(t, "jwk:"+auditKeyFingerprint(otherKey.PublicKey), refused.Actor)
	assert.Equal(t, "certificate:"+cert.SerialNumber.String(), refused.Resource)
	assert.Equal(t, "revoke", refused.Action)
	assert.Equal(t, audit.ResultFailure, refused.Result)
	assert.Equal(t, cert.SerialNumber.String(), refused.Details["serial_number"])
	assert.Equal(t, "request key is not the certificate's key", refused.Details["unauthorized_kind"])
	trail.expectEvents(t, "event_type="+string(audit.EventCertificateRevoked), 0)

	resp = httptest.NewRecorder()
	service.RevokeCertHandler(resp, revocationJWS{
		algorithm: jose.ES256, key: key.PrivateKey, payload: revokePayload(cert),
	}.request(t, service))
	require.Equal(t, http.StatusOK, resp.Code, "body: %s", resp.Body.String())

	revocations := trail.expectEvents(t, "event_type="+string(audit.EventCertificateRevoked), 1)
	require.Len(t, revocations.Items, 1)
	revoked := revocations.Items[0]
	assert.Equal(t, "jwk:"+auditKeyFingerprint(key.PublicKey), revoked.Actor)
	assert.Equal(t, "certificate:"+cert.SerialNumber.String(), revoked.Resource)
	assert.Equal(t, "revoke", revoked.Action)
	assert.Equal(t, audit.ResultSuccess, revoked.Result)
	assert.Equal(t, cert.SerialNumber.String(), revoked.Details["serial_number"])
	assert.EqualValues(t, RevocationReasonSuperseded, revoked.Details["reason_code"])
	assert.Equal(t, "certificate key", revoked.Details["signed_by"])

	// No account took part, so the trail must not name one.
	written, err := os.ReadFile(trail.logPath)
	require.NoError(t, err)
	assert.NotContains(t, string(written), "account:")
}

// TestRevokeCertHandler_CertificateKeyAuditFailure proves that a refusal on
// the certificate-key path is not answered as an ordinary one when its audit
// record cannot be written.
func TestRevokeCertHandler_CertificateKeyAuditFailure(t *testing.T) {
	trail := newAuditTrail(t, config.ACMEAuditConfig{})
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.SetAuditLogger(trail.logger)
	require.NoError(t, trail.logger.Close())

	key := generateTestKey(t)
	record, cert := storeCertificateForKey(t, service, key.PrivateKey)
	usedNonce, err := service.GetNonceService().Generate()
	require.NoError(t, err)
	require.NoError(t, service.redeemNonce(usedNonce))

	for name, jws := range map[string]revocationJWS{
		"another key": {key: generateTestKey(t).PrivateKey},
		"used nonce":  {key: key.PrivateKey, nonce: usedNonce},
	} {
		t.Run(name, func(t *testing.T) {
			jws.algorithm = jose.ES256
			jws.payload = revokePayload(cert)
			resp := httptest.NewRecorder()
			service.RevokeCertHandler(resp, jws.request(t, service))

			assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
			requireCertificateStatus(t, service, record, common.StatusValid)
		})
	}
}

// TestIsCertificateKey covers the key types go-jose already refuses in a
// protected header, so the comparison does not depend on that refusal.
func TestIsCertificateKey(t *testing.T) {
	key := generateTestKey(t)
	cert := &x509.Certificate{PublicKey: key.PublicKey}

	assert.True(t, isCertificateKey(&jose.JSONWebKey{Key: key.PublicKey}, cert))
	assert.False(t, isCertificateKey(&jose.JSONWebKey{Key: generateTestKey(t).PublicKey}, cert), "another key")
	assert.False(t, isCertificateKey(&jose.JSONWebKey{Key: key.PrivateKey}, cert), "private key")
	assert.False(t, isCertificateKey(&jose.JSONWebKey{Key: []byte("shared secret")}, cert), "symmetric key")
	assert.False(t, isCertificateKey(&jose.JSONWebKey{}, cert), "no key")
	assert.False(t, isCertificateKey(&jose.JSONWebKey{Key: key.PublicKey}, &x509.Certificate{PublicKey: struct{}{}}),
		"certificate key without Equal")
}

// Helper function to convert reason code to string for test names
func reasonToString(reason int) string {
	switch reason {
	case RevocationReasonUnspecified:
		return "unspecified"
	case RevocationReasonKeyCompromise:
		return "keyCompromise"
	case RevocationReasonCACertCompromise:
		return "caCertCompromise"
	case RevocationReasonAffiliationChanged:
		return "affiliationChanged"
	case RevocationReasonSuperseded:
		return "superseded"
	case RevocationReasonCessationOfOperation:
		return "cessationOfOperation"
	case RevocationReasonCertificateHold:
		return "certificateHold"
	default:
		return "invalid"
	}
}
