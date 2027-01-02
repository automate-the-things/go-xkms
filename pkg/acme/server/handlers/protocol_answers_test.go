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

//go:build codec_json

package handlers

import (
	"bytes"
	"context"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/audit"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	testIndexLink = `<https://acme.test.example.com/acme/directory>;rel="index"`

	// storeFailureCause is in the log of a store failure and never in the
	// answer.
	storeFailureCause = "disk controller offline"
)

var errStoreUnreadable = errors.New(storeFailureCause)

// unreadableFactory answers every read of accounts, authorizations and
// certificates with errStoreUnreadable.
type unreadableFactory struct {
	storage.Factory
}

type unreadableAccountDAO struct {
	qrdbsdk.GenericDAO[*entities.ACMEAccount]
}

func (unreadableAccountDAO) Get(context.Context, uint64) (*entities.ACMEAccount, error) {
	return nil, errStoreUnreadable
}

type unreadableAuthorizationDAO struct {
	qrdbsdk.GenericDAO[*entities.ACMEAuthorization]
}

func (unreadableAuthorizationDAO) Get(context.Context, uint64) (*entities.ACMEAuthorization, error) {
	return nil, errStoreUnreadable
}

type unreadableCertificateDAO struct {
	qrdbsdk.GenericDAO[*entities.ACMECertificate]
}

func (unreadableCertificateDAO) Get(context.Context, uint64) (*entities.ACMECertificate, error) {
	return nil, errStoreUnreadable
}

func (f unreadableFactory) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	dao, err := f.Factory.AccountDAO()
	return unreadableAccountDAO{dao}, err
}

func (f unreadableFactory) AuthorizationDAO(accountID uint64) (qrdbsdk.GenericDAO[*entities.ACMEAuthorization], error) {
	dao, err := f.Factory.AuthorizationDAO(accountID)
	return unreadableAuthorizationDAO{dao}, err
}

func (f unreadableFactory) CertificateDAO() (qrdbsdk.GenericDAO[*entities.ACMECertificate], error) {
	dao, err := f.Factory.CertificateDAO()
	return unreadableCertificateDAO{dao}, err
}

// readableAccounts is unreadableFactory with accounts that can be read, so a
// signed request authenticates and the handler's own read fails.
type readableAccounts struct {
	unreadableFactory
}

func (f readableAccounts) AccountDAO() (qrdbsdk.GenericDAO[*entities.ACMEAccount], error) {
	return f.Factory.AccountDAO()
}

// captureLog sends the service's log to the returned buffer.
func captureLog(service *RestService) *bytes.Buffer {
	var log bytes.Buffer
	service.logger = slog.New(slog.NewTextHandler(&log, nil))
	return &log
}

// assertStoreFailure checks the answer to a store that cannot be read: a
// serverInternal problem without the cause, and the cause in the log.
func assertStoreFailure(t *testing.T, resp *httptest.ResponseRecorder, log *bytes.Buffer) {
	t.Helper()
	assert.NotContains(t, resp.Body.String(), storeFailureCause)
	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
	assert.Contains(t, log.String(), storeFailureCause)
}

// signedEndpoint is one resource whose handler authenticates its request.
type signedEndpoint struct {
	name    string
	path    string
	handler http.HandlerFunc
	jwk     bool
}

// signedEndpoints lists every handler that calls parseKID or parseJWS.
// revoke-cert is there twice: it takes a request signed by an account and one
// signed by the certificate's key.
func signedEndpoints(service *RestService) []signedEndpoint {
	return []signedEndpoint{
		{name: "new-account", path: "/acme/new-account", handler: service.NewAccountHandler, jwk: true},
		{name: "account", path: "/acme/account/1", handler: service.AccountHandler},
		{name: "key-change", path: "/acme/key-change", handler: service.KeyChangeHandler},
		{name: "orders", path: "/acme/orders/1", handler: service.OrdersListHandler},
		{name: "new-order", path: "/acme/new-order", handler: service.NewOrderHandler},
		{name: "order", path: "/acme/order/1", handler: service.OrderHandler},
		{name: "finalize", path: "/acme/order/1/finalize", handler: service.OrderFinalizeHandler},
		{name: "device-configuration", path: "/acme/order/1/device-configuration", handler: service.OrderDeviceConfigurationHandler},
		{name: "authz", path: "/acme/authz/1", handler: service.AuthorizationHandler},
		{name: "challenge", path: "/acme/challenge/1", handler: service.ChallengeHandler},
		{name: "revoke-cert by account", path: "/acme/revoke-cert", handler: service.RevokeCertHandler},
		{name: "revoke-cert by certificate key", path: "/acme/revoke-cert", handler: service.RevokeCertHandler, jwk: true},
	}
}

func (e signedEndpoint) serve(req *http.Request) *httptest.ResponseRecorder {
	resp := httptest.NewRecorder()
	e.handler(resp, mux.SetURLVars(req, map[string]string{"id": "1"}))
	return resp
}

// requireFreshNonce checks that the answer carries a nonce the server accepts.
func requireFreshNonce(t *testing.T, service *RestService, header http.Header) {
	t.Helper()
	nonce := header.Get("Replay-Nonce")
	require.NotEmpty(t, nonce, "Replay-Nonce")
	require.NoError(t, service.redeemNonce(nonce), "the answer's nonce must be usable")
}

func TestSignedEndpoints_UsedNonceIsBadNonce(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	for _, endpoint := range signedEndpoints(service) {
		t.Run(endpoint.name, func(t *testing.T) {
			nonce, err := service.GetNonceService().Generate()
			require.NoError(t, err)
			require.NoError(t, service.redeemNonce(nonce))

			req := createJWSRequestWithNonce(t, service, key, nonce,
				service.baseRESTURI+endpoint.path, map[string]string{}, !endpoint.jwk, account.ID)
			resp := endpoint.serve(req)

			assertErrorType(t, resp, common.ErrTypeBadNonce, http.StatusBadRequest)
			requireFreshNonce(t, service, resp.Result().Header)
		})
	}
}

func TestSignedEndpoints_MalformedJWS(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	for _, endpoint := range signedEndpoints(service) {
		t.Run(endpoint.name, func(t *testing.T) {
			resp := endpoint.serve(createInvalidJWSRequest(t, service.baseRESTURI+endpoint.path))

			assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
			requireFreshNonce(t, service, resp.Result().Header)
		})
	}
}

// failNonces makes the service unable to mint a nonce. It still redeems those
// of its nonce service, with which the tests sign their requests.
func failNonces(service *RestService) {
	service.SetNonceGenerator(func() (string, error) {
		return "", errors.New("nonce source failed")
	})
}

// TestSignedEndpoints_NoBadNonceWithoutNonce covers a refusal for which no
// replacement nonce can be minted: a client could not retry on a badNonce
// without one.
func TestSignedEndpoints_NoBadNonceWithoutNonce(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	failNonces(service)
	log := captureLog(service)

	for _, endpoint := range signedEndpoints(service) {
		t.Run(endpoint.name, func(t *testing.T) {
			log.Reset()
			nonce, err := service.GetNonceService().Generate()
			require.NoError(t, err)
			require.NoError(t, service.redeemNonce(nonce))

			resp := endpoint.serve(createJWSRequestWithNonce(t, service, key, nonce,
				service.baseRESTURI+endpoint.path, map[string]string{}, !endpoint.jwk, account.ID))

			assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
			assert.Empty(t, resp.Result().Header.Get("Replay-Nonce"))
			assert.NotContains(t, resp.Body.String(), "nonce source failed")
			assert.Contains(t, log.String(), "nonce source failed")
		})
	}
}

// TestSignedEndpoints_UndecodableAccountKey covers a stored account key that
// cannot be decoded: a fault of the server, logged without the key.
func TestSignedEndpoints_UndecodableAccountKey(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	log := captureLog(service)
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)

	const undecodable = "stored-key-text"
	notAKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: []byte(undecodable)})
	encoded := base64.StdEncoding.EncodeToString([]byte(undecodable))
	require.Contains(t, string(notAKey), encoded, "the log is searched for the text of the PEM body")

	for name, stored := range map[string]string{
		"no PEM":        undecodable,
		"not a key":     string(notAKey),
		"no key at all": "",
	} {
		account.Key = stored
		require.NoError(t, accountDAO.Save(context.Background(), account))
		for _, endpoint := range signedEndpoints(service) {
			if endpoint.jwk {
				continue
			}
			t.Run(endpoint.name+"/"+name, func(t *testing.T) {
				log.Reset()
				resp := endpoint.serve(createJWSRequest(t, service, key,
					service.baseRESTURI+endpoint.path, nil, true, account.ID))

				assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
				assert.NotContains(t, resp.Body.String(), "decode")
				assert.Contains(t, log.String(), "failed to decode the stored key of account")
				for _, material := range []string{undecodable, encoded} {
					assert.NotContains(t, log.String(), material)
				}
			})
		}
	}
}

// TestSignedEndpoints_AccountProblems covers the refusals of a "kid" that
// names no usable account.
func TestSignedEndpoints_AccountProblems(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	log := captureLog(service)

	unknownKey := generateTestKey(t)
	unknownID, err := AccountIDFromPublicKey(unknownKey.PublicKey)
	require.NoError(t, err)

	deactivatedKey := generateTestKey(t)
	deactivated := createTestAccount(t, service, deactivatedKey)
	deactivated.Status = common.StatusDeactivated
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, accountDAO.Save(context.Background(), deactivated))

	for _, endpoint := range signedEndpoints(service) {
		if endpoint.jwk {
			continue
		}
		url := service.baseRESTURI + endpoint.path

		t.Run(endpoint.name+"/unknown account", func(t *testing.T) {
			resp := endpoint.serve(createJWSRequest(t, service, unknownKey, url, nil, true, unknownID))
			assertErrorType(t, resp, common.ErrTypeAccountDoesNotExist, http.StatusBadRequest)
		})

		t.Run(endpoint.name+"/deactivated account", func(t *testing.T) {
			resp := endpoint.serve(createJWSRequest(t, service, deactivatedKey, url, nil, true, deactivated.ID))
			assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
		})

		t.Run(endpoint.name+"/account store failure", func(t *testing.T) {
			readable := service.storageFactory
			service.storageFactory = unreadableFactory{readable}
			defer func() { service.storageFactory = readable }()
			log.Reset()

			resp := endpoint.serve(createJWSRequest(t, service, deactivatedKey, url, nil, true, deactivated.ID))
			assertStoreFailure(t, resp, log)
		})
	}
}

func TestSignedRequestProblem_AuditFailureIsServerInternal(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	problem := service.signedRequestProblem(fmt.Errorf("nonce: %w", &audit.ErrAuditWriteFailed{}))
	assert.Equal(t, common.ServerInternal("Failed to record audit event"), problem)
}

func TestMethodNotAllowedIsAProblem(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	for name, handler := range map[string]http.HandlerFunc{
		"/acme/authz/1":   service.AuthorizationHandler,
		"/acme/order/1":   service.OrderHandler,
		"/acme/new-nonce": service.NewNonceHandler,
	} {
		t.Run(name, func(t *testing.T) {
			req := createJWSRequest(t, service, key, service.baseRESTURI+name, nil, true, account.ID)
			req.Method = http.MethodDelete
			resp := httptest.NewRecorder()
			handler(resp, req)
			assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusMethodNotAllowed)
		})
	}
}

func TestNewNonce_LinkHeader(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	resp := httptest.NewRecorder()
	service.NewNonceHandler(resp, httptest.NewRequest(http.MethodHead, service.baseRESTURI+"/acme/new-nonce", nil))

	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, testIndexLink, resp.Result().Header.Get("Link"))
}

func TestRespondWithAccount_LinkHeader(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	account := createTestAccount(t, service, generateTestKey(t))

	resp := httptest.NewRecorder()
	service.respondWithAccount(resp, account, http.StatusOK)

	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, testIndexLink, resp.Result().Header.Get("Link"))
}

// TestNewOrder_AnswerHeaders reads the headers as sent: the recorder's own
// header map also shows those set after the status was written.
func TestNewOrder_AnswerHeaders(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.challengeMap[common.ChallengeTypeHTTP01] = nil
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	resp := httptest.NewRecorder()
	service.NewOrderHandler(resp, createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-order", NewOrderRequest{
		Identifiers: []entities.ACMEIdentifier{{Type: common.AuthzTypeDNS, Value: "example.com"}},
	}, true, account.ID))

	require.Equal(t, http.StatusCreated, resp.Code)
	header := resp.Result().Header
	assert.Equal(t, "application/json", header.Get("Content-Type"))
	assert.Equal(t, testIndexLink, header.Get("Link"))
	assert.Contains(t, header.Get("Location"), "/acme/order/")
	requireFreshNonce(t, service, header)
}

// requireOrderRefused sends the order and checks it is refused as malformed,
// with a detail that contains detail, and that nothing was stored.
func requireOrderRefused(t *testing.T, order any, detail string) {
	t.Helper()
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	service.challengeMap[common.ChallengeTypeHTTP01] = nil
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	resp := httptest.NewRecorder()
	service.NewOrderHandler(resp, createJWSRequest(t, service, key,
		service.baseRESTURI+"/acme/new-order", order, true, account.ID))

	assert.Contains(t, resp.Body.String(), detail)
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)

	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	require.NoError(t, orderDAO.ForEachPage(context.Background(), qrdbsdk.PageQuery{PageSize: 10},
		func(page qrdbsdk.PageResult[*entities.ACMEOrder]) error {
			assert.Empty(t, page.Entities, "a refused order must not be stored")
			return nil
		}))
	authzDAO, err := service.storageFactory.AuthorizationDAO(account.ID)
	require.NoError(t, err)
	require.NoError(t, authzDAO.ForEachPage(context.Background(), qrdbsdk.PageQuery{PageSize: 10},
		func(page qrdbsdk.PageResult[*entities.ACMEAuthorization]) error {
			assert.Empty(t, page.Entities, "a refused order must leave no authorization")
			return nil
		}))
}

func TestNewOrder_ValidityDatesRefused(t *testing.T) {
	const from, to = "2025-01-01T00:00:00Z", "2026-01-01T00:00:00Z"
	for name, order := range map[string]NewOrderRequest{
		"notBefore": {NotBefore: from},
		"notAfter":  {NotAfter: to},
		"both":      {NotBefore: from, NotAfter: to},
	} {
		t.Run(name, func(t *testing.T) {
			order.Identifiers = []entities.ACMEIdentifier{{Type: common.AuthzTypeDNS, Value: "example.com"}}
			requireOrderRefused(t, order, "notBefore and notAfter")
		})
	}
}

// TestNewOrder_ValidityMembersRefused sends raw JSON: an encoded
// NewOrderRequest drops an empty member.
func TestNewOrder_ValidityMembersRefused(t *testing.T) {
	for _, member := range []string{"notBefore", "notAfter"} {
		for _, value := range []string{`""`, `null`, `"2026-01-01T00:00:00Z"`} {
			t.Run(member+" "+value, func(t *testing.T) {
				requireOrderRefused(t, json.RawMessage(fmt.Sprintf(
					`{"identifiers":[{"type":"dns","value":"example.com"}],%q:%s}`, member, value)),
					"notBefore and notAfter")
			})
		}
	}
}

func TestNewOrder_NoIdentifiersRefused(t *testing.T) {
	for name, identifiers := range map[string][]entities.ACMEIdentifier{
		"absent": nil,
		"empty":  {},
	} {
		t.Run(name, func(t *testing.T) {
			requireOrderRefused(t, NewOrderRequest{Identifiers: identifiers}, "no identifiers")
		})
	}
}

func revokeRequest(t *testing.T, service *RestService, key *TestKey, accountID uint64, certificate string) *http.Request {
	t.Helper()
	return createJWSRequest(t, service, key, service.baseRESTURI+"/acme/revoke-cert",
		RevokeCertRequest{Certificate: certificate, Reason: RevocationReasonKeyCompromise}, true, accountID)
}

func TestRevoke_AlreadyRevoked(t *testing.T) {
	t.Run("revoked through this server", func(t *testing.T) {
		service, _, cleanup := setupTestService(t)
		defer cleanup()
		mockCA := &mockRevokeCA{}
		service.ca = mockCA
		key := generateTestKey(t)
		account := createTestAccount(t, service, key)
		_, cert := createTestCertificateWithAuthorization(t, service, key, account.ID)
		certificate := base64.RawURLEncoding.EncodeToString(cert.Raw)

		first := httptest.NewRecorder()
		service.RevokeCertHandler(first, revokeRequest(t, service, key, account.ID, certificate))
		require.Equal(t, http.StatusOK, first.Code)
		requireFreshNonce(t, service, first.Result().Header)

		mockCA.revokeCertCalled = false
		second := httptest.NewRecorder()
		service.RevokeCertHandler(second, revokeRequest(t, service, key, account.ID, certificate))
		assertErrorType(t, second, common.ErrTypeAlreadyRevoked, http.StatusBadRequest)
		assert.False(t, mockCA.revokeCertCalled, "the CA must not be asked again")
	})

	// The CA knows a revocation the ACME record does not: the answer is the
	// same and the record catches up.
	t.Run("revoked at the CA only", func(t *testing.T) {
		service, _, cleanup := setupTestService(t)
		defer cleanup()
		service.ca = &mockRevokeCA{revokeCertErr: fmt.Errorf("revoke: %w", ca.ErrAlreadyRevoked)}
		key := generateTestKey(t)
		account := createTestAccount(t, service, key)
		record, cert := createTestCertificateWithAuthorization(t, service, key, account.ID)

		resp := httptest.NewRecorder()
		service.RevokeCertHandler(resp, revokeRequest(t, service, key, account.ID,
			base64.RawURLEncoding.EncodeToString(cert.Raw)))
		assertErrorType(t, resp, common.ErrTypeAlreadyRevoked, http.StatusBadRequest)

		certificateDAO, err := service.storageFactory.CertificateDAO()
		require.NoError(t, err)
		stored, err := certificateDAO.Get(context.Background(), record.EntityID())
		require.NoError(t, err)
		assert.Equal(t, common.StatusRevoked, stored.Status)
	})

	// Whether a certificate is revoked is not told to a requester that may
	// not revoke it.
	t.Run("requester is not authorized", func(t *testing.T) {
		service, _, cleanup := setupTestService(t)
		defer cleanup()
		service.ca = &mockRevokeCA{}
		key := generateTestKey(t)
		account := createTestAccount(t, service, key)
		_, cert := createTestCertificateWithAuthorization(t, service, key, account.ID)
		certificate := base64.RawURLEncoding.EncodeToString(cert.Raw)

		first := httptest.NewRecorder()
		service.RevokeCertHandler(first, revokeRequest(t, service, key, account.ID, certificate))
		require.Equal(t, http.StatusOK, first.Code)

		otherKey := generateTestKey(t)
		other := createTestAccount(t, service, otherKey)
		second := httptest.NewRecorder()
		service.RevokeCertHandler(second, revokeRequest(t, service, otherKey, other.ID, certificate))
		assertErrorType(t, second, common.ErrTypeUnauthorized, http.StatusUnauthorized)
	})
}

func TestRevoke_UndecodableCertificateIsAProblem(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	for name, certificate := range map[string]string{
		"not base64url":     "!!!not-base64!!!",
		"not a certificate": base64.RawURLEncoding.EncodeToString([]byte("not a certificate")),
	} {
		t.Run(name, func(t *testing.T) {
			resp := httptest.NewRecorder()
			service.RevokeCertHandler(resp, revokeRequest(t, service, key, account.ID, certificate))
			assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
		})
	}
}

func TestRevoke_StoreFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	mockCA := &mockRevokeCA{}
	service.ca = mockCA
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	_, cert := createTestCertificateWithAuthorization(t, service, key, account.ID)
	log := captureLog(service)
	service.storageFactory = readableAccounts{unreadableFactory{service.storageFactory}}

	resp := httptest.NewRecorder()
	service.RevokeCertHandler(resp, revokeRequest(t, service, key, account.ID,
		base64.RawURLEncoding.EncodeToString(cert.Raw)))

	assertStoreFailure(t, resp, log)
	assert.False(t, mockCA.revokeCertCalled)
}

func TestAuthorizationHandler_StoreFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	log := captureLog(service)
	service.storageFactory = readableAccounts{unreadableFactory{service.storageFactory}}

	for _, method := range []string{http.MethodGet, http.MethodPost} {
		t.Run(method, func(t *testing.T) {
			log.Reset()
			req := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/authz/1", nil, true, account.ID)
			req.Method = method
			resp := httptest.NewRecorder()
			service.AuthorizationHandler(resp, req)
			assertStoreFailure(t, resp, log)
		})
	}
}

func TestCertificateHandler_StoreFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	log := captureLog(service)
	service.storageFactory = unreadableFactory{service.storageFactory}

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/cert/1a2b3c", nil)
	resp := httptest.NewRecorder()
	service.CertificateHandler(resp, mux.SetURLVars(req, map[string]string{"id": "1a2b3c"}))

	assertStoreFailure(t, resp, log)
}

func TestCertificateHandler_PostCarriesNonce(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	record, _ := createTestCertificateWithSerial(t, service, generateTestKey(t))

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/cert/"+record.Serial, nil)
	resp := httptest.NewRecorder()
	service.CertificateHandler(resp, mux.SetURLVars(req, map[string]string{"id": record.Serial}))

	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, record.PEM, resp.Body.String())
	requireFreshNonce(t, service, resp.Result().Header)
}

func TestRenewalInfoHandler_StoreFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	now := time.Now()
	cert := renewalInfoTestCert(t, service, 7, common.StatusValid, now.Add(-time.Hour), now.Add(time.Hour))
	id, err := common.NewCertID(cert)
	require.NoError(t, err)
	log := captureLog(service)
	service.storageFactory = unreadableFactory{service.storageFactory}

	resp := httptest.NewRecorder()
	renewalInfoRouter(service).ServeHTTP(resp,
		httptest.NewRequest(http.MethodGet, "/acme/renewal-info/"+id.String(), nil))

	assertStoreFailure(t, resp, log)
}

func TestKeyChange_AnswerCarriesNonce(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	oldKey, newKey := generateTestKey(t), generateTestKey(t)
	account := createTestAccount(t, service, oldKey)

	resp := httptest.NewRecorder()
	service.KeyChangeHandler(resp, createKeyChangeRequest(t, service, oldKey, newKey, account.ID))

	require.Equal(t, http.StatusOK, resp.Code)
	requireFreshNonce(t, service, resp.Result().Header)
}

// TestKeyChange_NonceFailureKeepsOldKey covers a rollover that is answered with
// an error because no nonce can be minted: the account keeps its key.
func TestKeyChange_NonceFailureKeepsOldKey(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	oldKey, newKey := generateTestKey(t), generateTestKey(t)
	account := createTestAccount(t, service, oldKey)
	generator := service.nonceGenerator
	failNonces(service)

	resp := httptest.NewRecorder()
	service.KeyChangeHandler(resp, createKeyChangeRequest(t, service, oldKey, newKey, account.ID))
	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)

	service.SetNonceGenerator(generator)
	ordersURL := fmt.Sprintf("%s/acme/orders/%d", service.baseRESTURI, account.ID)
	orders := func(key *TestKey) *httptest.ResponseRecorder {
		resp := httptest.NewRecorder()
		service.OrdersListHandler(resp, mux.SetURLVars(
			createJWSRequest(t, service, key, ordersURL, nil, true, account.ID),
			map[string]string{"id": fmt.Sprint(account.ID)}))
		return resp
	}
	assert.Equal(t, http.StatusOK, orders(oldKey).Code, "the old key still signs requests")
	assertErrorType(t, orders(newKey), common.ErrTypeMalformedError, http.StatusBadRequest)
}
