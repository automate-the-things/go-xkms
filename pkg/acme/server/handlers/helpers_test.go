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
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"strconv"
	"testing"

	"github.com/go-jose/go-jose/v4"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/stretchr/testify/require"
)

// MockStorageFactoryWithAccountDAO wraps factory to return mock account DAO
type MockStorageFactoryWithAccountDAO struct {
	storage.Factory
	accountDAO    qrdbsdk.GenericDAO[*entities.ACMEAccount]
	failAccountDA bool
}

func (m *MockStorageFactoryWithAccountDAO) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	if m.failAccountDA {
		return nil, caerrors.StorageFailureError("mock account DAO creation failure")
	}
	if m.accountDAO != nil {
		return m.accountDAO, nil
	}
	return m.Factory.AccountDAO()
}

// MockStorageFactoryWithFailingAuthzDAO fails authorization DAO creation
type MockStorageFactoryWithFailingAuthzDAO struct {
	storage.Factory
	failAuthzDAO bool
	failOrderDAO bool
}

func (m *MockStorageFactoryWithFailingAuthzDAO) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	if m.failAuthzDAO {
		return nil, caerrors.StorageFailureError("mock authz DAO creation failure")
	}
	return m.Factory.AuthorizationDAO(accountID)
}

func (m *MockStorageFactoryWithFailingAuthzDAO) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	if m.failOrderDAO {
		return nil, caerrors.StorageFailureError("mock order DAO creation failure")
	}
	return m.Factory.OrderDAO(accountID)
}

// formatAccountID renders an account ID in its decimal string form for URLs.
func formatAccountID(id uint64) string {
	return strconv.FormatUint(id, 10)
}

// errNotFound is a local sentinel error used by mock DAOs.
var errNotFound = errors.New("not found")

// MockStorageFactoryOrderDAOFailure90 fails order DAO creation
type MockStorageFactoryOrderDAOFailure90 struct {
	storage.Factory
	failOrderDAO  bool
	orderDAOError error
}

func (m *MockStorageFactoryOrderDAOFailure90) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	if m.failOrderDAO {
		if m.orderDAOError != nil {
			return nil, m.orderDAOError
		}
		return nil, caerrors.StorageFailureError("mock order DAO creation failure")
	}
	return m.Factory.OrderDAO(accountID)
}

// setupTestServiceWithMockCAForCoverage creates a test service with a mock CA
func setupTestServiceWithMockCAForCoverage(t *testing.T) (*RestService, *MockCAForFinalize, func()) {
	return setupTestServiceWithMockCA(t)
}

// MockStorageFactory92AuthzFail wraps factory that fails AuthorizationDAO.
type MockStorageFactory92AuthzFail struct {
	realFactory  storage.Factory
	failAuthzDAO bool
}

func (m *MockStorageFactory92AuthzFail) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	return m.realFactory.OrderDAO(accountID)
}

func (m *MockStorageFactory92AuthzFail) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	return m.realFactory.CertificateDAO()
}

func (m *MockStorageFactory92AuthzFail) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	return m.realFactory.AccountDAO()
}

func (m *MockStorageFactory92AuthzFail) NonceDAO() (qrdbsdk.GenericDAO[*entities.ACMENonce], error) {
	return m.realFactory.NonceDAO()
}

func (m *MockStorageFactory92AuthzFail) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	if m.failAuthzDAO {
		return nil, caerrors.StorageFailureError("mock authz DAO failure")
	}
	return m.realFactory.AuthorizationDAO(accountID)
}

func (m *MockStorageFactory92AuthzFail) ChallengeDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return m.realFactory.ChallengeDAO(accountID)
}

func (m *MockStorageFactory92AuthzFail) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return m.realFactory.ExternalAccountBindingDAO()
}

// MockStorageFactory92AccountDAOFail fails AccountDAO() on a specific call.
type MockStorageFactory92AccountDAOFail struct {
	realFactory storage.Factory
	failOnCall  int
	callCount   int
}

func (m *MockStorageFactory92AccountDAOFail) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	return m.realFactory.OrderDAO(accountID)
}

func (m *MockStorageFactory92AccountDAOFail) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	return m.realFactory.CertificateDAO()
}

func (m *MockStorageFactory92AccountDAOFail) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	m.callCount++
	if m.callCount >= m.failOnCall {
		return nil, caerrors.StorageFailureError("mock AccountDAO creation failure")
	}
	return m.realFactory.AccountDAO()
}

func (m *MockStorageFactory92AccountDAOFail) NonceDAO() (qrdbsdk.GenericDAO[*entities.ACMENonce], error) {
	return m.realFactory.NonceDAO()
}

func (m *MockStorageFactory92AccountDAOFail) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	return m.realFactory.AuthorizationDAO(accountID)
}

func (m *MockStorageFactory92AccountDAOFail) ChallengeDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return m.realFactory.ChallengeDAO(accountID)
}

func (m *MockStorageFactory92AccountDAOFail) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return m.realFactory.ExternalAccountBindingDAO()
}

// MockStorageFactory92 wraps the real factory but fails account saves
// on a specific call count.
type MockStorageFactory92 struct {
	realFactory        storage.Factory
	failAccountSaveOn  int
	failOrderDAOCreate bool
	failAccountDAOOn   bool
}

func (m *MockStorageFactory92) OrderDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEOrder], error) {
	if m.failOrderDAOCreate {
		return nil, caerrors.StorageFailureError("mock order DAO creation failure")
	}
	return m.realFactory.OrderDAO(accountID)
}

func (m *MockStorageFactory92) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	return m.realFactory.CertificateDAO()
}

func (m *MockStorageFactory92) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	if m.failAccountDAOOn {
		return nil, caerrors.StorageFailureError("mock account DAO creation failure")
	}
	dao, err := m.realFactory.AccountDAO()
	if err != nil {
		return nil, err
	}
	if m.failAccountSaveOn > 0 {
		return &MockAccountDAO92{
			GenericDAO:     dao,
			failSaveOnCall: m.failAccountSaveOn,
		}, nil
	}
	return dao, nil
}

func (m *MockStorageFactory92) NonceDAO() (qrdbsdk.GenericDAO[*entities.ACMENonce], error) {
	return m.realFactory.NonceDAO()
}

func (m *MockStorageFactory92) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	return m.realFactory.AuthorizationDAO(accountID)
}

func (m *MockStorageFactory92) ChallengeDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEChallenge], error) {
	return m.realFactory.ChallengeDAO(accountID)
}

func (m *MockStorageFactory92) ExternalAccountBindingDAO() (qrdbsdk.GenericDAO[*entities.ExternalAccountBinding], error) {
	return m.realFactory.ExternalAccountBindingDAO()
}

// MockAccountDAO92 wraps a real DAO but fails save on a specific call.
type MockAccountDAO92 struct {
	qrdbsdk.GenericDAO[*entities.ACMEAccount]
	failSaveOnCall int
	saveCallCount  int
}

func (m *MockAccountDAO92) Save(ctx context.Context, account *entities.ACMEAccount) error {
	m.saveCallCount++
	if m.saveCallCount >= m.failSaveOnCall {
		return caerrors.StorageFailureError("mock account save failure")
	}
	return m.GenericDAO.Save(ctx, account)
}

// buildEABJWS constructs an EAB JWS structure for testing the Verify method.
func buildEABJWS(t *testing.T, header entities.ExternalAccountBindingProtectedHeader, payload interface{}, macKey []byte) map[string]interface{} {
	t.Helper()
	headerBytes, err := json.Marshal(header)
	require.NoError(t, err)
	protectedB64 := base64.RawURLEncoding.EncodeToString(headerBytes)

	payloadBytes, err := json.Marshal(payload)
	require.NoError(t, err)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadBytes)

	sigInput := protectedB64 + "." + payloadB64
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte(sigInput))
	sigB64 := base64.RawURLEncoding.EncodeToString(mac.Sum(nil))

	return map[string]interface{}{
		"protected": protectedB64,
		"payload":   payloadB64,
		"signature": sigB64,
	}
}

func mustGenerateECKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

// Helper to create EAB JWS for testing
func createCoverageEABJWS(t *testing.T, macKey []byte, kid string, url string, accountJWK *jose.JSONWebKey) map[string]interface{} {
	// Create the protected header
	protectedHeader := map[string]interface{}{
		"alg": "HS256",
		"kid": kid,
		"url": url,
	}
	protectedJSON, err := json.Marshal(protectedHeader)
	require.NoError(t, err)
	protectedB64 := base64.RawURLEncoding.EncodeToString(protectedJSON)

	// Create the payload (account JWK)
	payloadJSON, err := json.Marshal(accountJWK)
	require.NoError(t, err)
	payloadB64 := base64.RawURLEncoding.EncodeToString(payloadJSON)

	// Create the signature
	signatureInput := protectedB64 + "." + payloadB64
	mac := hmac.New(sha256.New, macKey)
	mac.Write([]byte(signatureInput))
	signature := mac.Sum(nil)
	signatureB64 := base64.RawURLEncoding.EncodeToString(signature)

	return map[string]interface{}{
		"protected": protectedB64,
		"payload":   payloadB64,
		"signature": signatureB64,
	}
}
