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
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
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
	"github.com/stretchr/testify/require"
)

// TestCov92_KeyChangeHandler_SaveAccountFailure tests the path where saving
// the updated account key fails after all validations pass.
func TestCov92_KeyChangeHandler_SaveAccountFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)

	account := createTestAccount(t, service, oldKey)

	mockFactory := &MockStorageFactory92{
		realFactory:       service.storageFactory,
		failAccountSaveOn: 1,
	}
	service.storageFactory = mockFactory

	req := createKeyChangeRequest(t, service, oldKey, newKey, account.ID)

	resp := httptest.NewRecorder()
	service.KeyChangeHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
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

// TestCov92_KeyChangeHandler_AccountDAOCreationFailure tests the path where
// AccountDAO creation fails in the KeyChangeHandler.
func TestCov92_KeyChangeHandler_AccountDAOCreationFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)

	account := createTestAccount(t, service, oldKey)

	// Replace storage factory with mock that fails on AccountDAO creation
	mockFactory := &MockStorageFactory92{
		realFactory:      service.storageFactory,
		failAccountDAOOn: true,
	}
	service.storageFactory = mockFactory

	req := createKeyChangeRequest(t, service, oldKey, newKey, account.ID)

	resp := httptest.NewRecorder()
	service.KeyChangeHandler(resp, req)

	// parseKID creates its own AccountDAO which will fail
	require.Equal(t, http.StatusBadRequest, resp.Code)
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

// TestCov92_KeyChangeHandler_AccountDAOCreateError tests the error path when
// AccountDAO creation fails within the KeyChangeHandler (not in parseKID).
func TestCov92_KeyChangeHandler_AccountDAOCreateError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)

	account := createTestAccount(t, service, oldKey)

	// Replace with mock that fails AccountDAO on second call
	// parseKID calls AccountDAO first, then KeyChangeHandler calls it second
	mockFactory := &MockStorageFactory92AccountDAOFail{
		realFactory: service.storageFactory,
		failOnCall:  2, // Fail on second AccountDAO() call
	}
	service.storageFactory = mockFactory

	req := createKeyChangeRequest(t, service, oldKey, newKey, account.ID)

	resp := httptest.NewRecorder()
	service.KeyChangeHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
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

// TestCov92_KeyChangeHandler_AccountNotFoundInHandler tests the error path
// where the account is found during parseKID but returns not-found during
// KeyChangeHandler's own Get call (simulating a concurrent deletion).
func TestCov92_KeyChangeHandler_AccountNotFoundInHandler(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)

	account := createTestAccount(t, service, oldKey)

	// Mock: first Get succeeds (parseKID), second Get fails with NotFound
	// (KeyChangeHandler's own Get at line 75)
	mockFactory := &MockStorageFactory92AccountGetNotFound{
		realFactory:         service.storageFactory,
		failGetWithNotFound: 2, // Fail on 2nd Get with NotFound
	}
	service.storageFactory = mockFactory

	req := createKeyChangeRequest(t, service, oldKey, newKey, account.ID)

	resp := httptest.NewRecorder()
	service.KeyChangeHandler(resp, req)

	// Should fail because account not found during handler's Get
	require.NotEqual(t, http.StatusOK, resp.Code)
}

// TestCov92_KeyChangeHandler_AccountGetStorageError tests the storage error
// path (non-NotFound) when retrieving the persisted account in KeyChangeHandler.
func TestCov92_KeyChangeHandler_AccountGetStorageError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)

	account := createTestAccount(t, service, oldKey)

	// Replace factory with one that returns a DAO that fails on the second Get
	// (first Get is in parseKID, second is in KeyChangeHandler line 75)
	mockFactory := &MockStorageFactory92AccountGet{
		realFactory:   service.storageFactory,
		failGetOnCall: 2, // Fail on second Get (in KeyChangeHandler)
	}
	service.storageFactory = mockFactory

	req := createKeyChangeRequest(t, service, oldKey, newKey, account.ID)

	resp := httptest.NewRecorder()
	service.KeyChangeHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

// TestCov92_KeyChangeHandler_ForEachPageError tests the error path when
// ForEachPage fails while listing accounts for key conflict check.
func TestCov92_KeyChangeHandler_ForEachPageError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	oldKey := generateTestKey(t)
	newKey := generateTestKey(t)

	account := createTestAccount(t, service, oldKey)

	mockFactory := &MockStorageFactory92ForEachPage{
		realFactory:     service.storageFactory,
		failForEachPage: true,
	}
	service.storageFactory = mockFactory

	req := createKeyChangeRequest(t, service, oldKey, newKey, account.ID)

	resp := httptest.NewRecorder()
	service.KeyChangeHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

// MockStorageFactory92AccountGet wraps real factory, fails account Get on specific call.
type MockStorageFactory92AccountGet struct {
	realFactory   storage.Factory
	failGetOnCall int
	callCount     int
}

func (m *MockStorageFactory92AccountGet) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	return m.realFactory.OrderDAO(accountID)
}

func (m *MockStorageFactory92AccountGet) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	return m.realFactory.CertificateDAO()
}

func (m *MockStorageFactory92AccountGet) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	dao, err := m.realFactory.AccountDAO()
	if err != nil {
		return nil, err
	}
	return &MockAccountDAO92Get{
		GenericDAO: dao,
		failOnCall: m.failGetOnCall,
		callCount:  &m.callCount,
	}, nil
}

func (m *MockStorageFactory92AccountGet) NonceDAO() (qrdbsdk.GenericDAO[*entities.ACMENonce], error) {
	return m.realFactory.NonceDAO()
}

func (m *MockStorageFactory92AccountGet) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	return m.realFactory.AuthorizationDAO(accountID)
}

func (m *MockStorageFactory92AccountGet) ChallengeDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return m.realFactory.ChallengeDAO(accountID)
}

func (m *MockStorageFactory92AccountGet) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return m.realFactory.ExternalAccountBindingDAO()
}

// MockAccountDAO92Get fails Get on a specific call number.
type MockAccountDAO92Get struct {
	qrdbsdk.GenericDAO[*entities.ACMEAccount]
	failOnCall int
	callCount  *int
}

func (m *MockAccountDAO92Get) Get(ctx context.Context, id uint64) (*entities.ACMEAccount, error) {
	*m.callCount++
	if *m.callCount >= m.failOnCall {
		return nil, caerrors.StorageFailureError("mock storage error on account get")
	}
	return m.GenericDAO.Get(ctx, id)
}

// MockStorageFactory92ForEachPage wraps real factory, fails ForEachPage.
type MockStorageFactory92ForEachPage struct {
	realFactory     storage.Factory
	failForEachPage bool
}

func (m *MockStorageFactory92ForEachPage) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	return m.realFactory.OrderDAO(accountID)
}

func (m *MockStorageFactory92ForEachPage) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	return m.realFactory.CertificateDAO()
}

func (m *MockStorageFactory92ForEachPage) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	dao, err := m.realFactory.AccountDAO()
	if err != nil {
		return nil, err
	}
	if m.failForEachPage {
		return &MockAccountDAO92ForEach{
			GenericDAO: dao,
		}, nil
	}
	return dao, nil
}

func (m *MockStorageFactory92ForEachPage) NonceDAO() (qrdbsdk.GenericDAO[*entities.ACMENonce], error) {
	return m.realFactory.NonceDAO()
}

func (m *MockStorageFactory92ForEachPage) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	return m.realFactory.AuthorizationDAO(accountID)
}

func (m *MockStorageFactory92ForEachPage) ChallengeDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return m.realFactory.ChallengeDAO(accountID)
}

func (m *MockStorageFactory92ForEachPage) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return m.realFactory.ExternalAccountBindingDAO()
}

// MockAccountDAO92ForEach wraps real DAO, fails ForEachPage.
type MockAccountDAO92ForEach struct {
	qrdbsdk.GenericDAO[*entities.ACMEAccount]
}

func (m *MockAccountDAO92ForEach) ForEachPage(ctx context.Context, query qrdbsdk.PageQuery, fn qrdbsdk.PagerFunc[*entities.ACMEAccount]) error {
	return caerrors.StorageFailureError("mock ForEachPage error")
}

// MockStorageFactory92AccountGetNotFound wraps factory, fails account Get with NotFound.
type MockStorageFactory92AccountGetNotFound struct {
	realFactory         storage.Factory
	failGetWithNotFound int
	callCount           int
}

func (m *MockStorageFactory92AccountGetNotFound) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	return m.realFactory.OrderDAO(accountID)
}

func (m *MockStorageFactory92AccountGetNotFound) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	return m.realFactory.CertificateDAO()
}

func (m *MockStorageFactory92AccountGetNotFound) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	dao, err := m.realFactory.AccountDAO()
	if err != nil {
		return nil, err
	}
	return &MockAccountDAO92GetNotFound{
		GenericDAO: dao,
		failOnCall: m.failGetWithNotFound,
		callCount:  &m.callCount,
	}, nil
}

func (m *MockStorageFactory92AccountGetNotFound) NonceDAO() (qrdbsdk.GenericDAO[*entities.ACMENonce], error) {
	return m.realFactory.NonceDAO()
}

func (m *MockStorageFactory92AccountGetNotFound) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	return m.realFactory.AuthorizationDAO(accountID)
}

func (m *MockStorageFactory92AccountGetNotFound) ChallengeDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return m.realFactory.ChallengeDAO(accountID)
}

func (m *MockStorageFactory92AccountGetNotFound) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return m.realFactory.ExternalAccountBindingDAO()
}

// MockAccountDAO92GetNotFound wraps real DAO, fails Get with NotFound on specific call.
type MockAccountDAO92GetNotFound struct {
	qrdbsdk.GenericDAO[*entities.ACMEAccount]
	failOnCall int
	callCount  *int
}

func (m *MockAccountDAO92GetNotFound) Get(ctx context.Context, id uint64) (*entities.ACMEAccount, error) {
	*m.callCount++
	if *m.callCount >= m.failOnCall {
		return nil, qrdbsdk.DAONotFoundError{EntityType: "account", ID: id}
	}
	return m.GenericDAO.Get(ctx, id)
}
