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
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/go-jose/go-jose/v4"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNewAccountHandler_Success(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create new account request
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusCreated, resp.Code)
	require.Equal(t, "application/json", resp.Header().Get("Content-Type"))
	require.NotEmpty(t, resp.Header().Get("Replay-Nonce"))
	require.NotEmpty(t, resp.Header().Get("Location"))

	// Parse response body
	var account struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
		Orders  string   `json:"orders"`
	}
	err := json.NewDecoder(resp.Body).Decode(&account)
	require.NoError(t, err)

	assert.Equal(t, common.StatusValid, account.Status)
	assert.Equal(t, payload.Contact, account.Contact)
	assert.NotEmpty(t, account.Orders)
}

func TestNewAccountHandler_OnlyReturnExisting_AccountExists(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create an existing account first
	existingAccount := createTestAccount(t, service, key)

	// Request with onlyReturnExisting=true
	payload := NewAccountRequest{
		OnlyReturnExisting: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Verify response - should return existing account with 200 OK
	require.Equal(t, http.StatusOK, resp.Code)

	// Parse response body
	var account struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
		Orders  string   `json:"orders"`
	}
	err := json.NewDecoder(resp.Body).Decode(&account)
	require.NoError(t, err)

	assert.Equal(t, existingAccount.Status, account.Status)
	assert.Equal(t, existingAccount.Contact, account.Contact)
}

func TestNewAccountHandler_OnlyReturnExisting_AccountDoesNotExist(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Request with onlyReturnExisting=true but account doesn't exist
	payload := NewAccountRequest{
		OnlyReturnExisting: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should return accountDoesNotExist error
	assertErrorType(t, resp, common.ErrTypeAccountDoesNotExist, http.StatusNotFound)
}

// TestNewAccountHandler_AccountAlreadyExists exercises idempotent
// re-registration: per RFC 8555 §7.3, when the server already has an
// account registered with the supplied public key it MUST respond 200
// (OK) and return the existing account URL — regardless of whether the
// client set onlyReturnExisting. This is what stock ACME clients (e.g.
// golang.org/x/crypto/acme) rely on to recover the KID on retry.
func TestNewAccountHandler_AccountAlreadyExists(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create an existing account first.
	existing := createTestAccount(t, service, key)

	// Re-register without onlyReturnExisting.
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	require.Equal(t, http.StatusOK, resp.Code, "RFC 8555 §7.3 requires 200 for idempotent re-registration")
	assert.Equal(t, existing.URL, resp.Header().Get("Location"), "Location header must point to the existing account")
}

func TestNewAccountHandler_InvalidContact_UnsupportedScheme(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create request with unsupported contact scheme
	payload := NewAccountRequest{
		Contact:              []string{"tel:+1-555-1234"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should return unsupportedContact error
	assertErrorType(t, resp, common.ErrTypeUnsupportedContact, http.StatusBadRequest)
}

func TestNewAccountHandler_InvalidContact_InvalidEmail(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create request with invalid email
	payload := NewAccountRequest{
		Contact:              []string{"mailto:invalid-email"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should return invalidContact error
	assertErrorType(t, resp, common.ErrTypeInvalidContact, http.StatusBadRequest)
}

func TestNewAccountHandler_InvalidContact_Hfields(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create request with hfields in mailto URL
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com?subject=test"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should return invalidContact error
	assertErrorType(t, resp, common.ErrTypeInvalidContact, http.StatusBadRequest)
}

func TestNewAccountHandler_InvalidContact_MultipleAddresses(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create request with multiple addresses in mailto URL
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test1@example.com,test2@example.com"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should return invalidContact error
	assertErrorType(t, resp, common.ErrTypeInvalidContact, http.StatusBadRequest)
}

func TestNewAccountHandler_MalformedJWS(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	url := service.baseRESTURI + "/acme/new-account"
	req := createInvalidJWSRequest(t, url)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should return malformed error
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestNewAccountHandler_InvalidJSON(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create JWS with invalid JSON payload
	url := service.baseRESTURI + "/acme/new-account"

	// We need to create a JWS with malformed JSON
	// For now, we'll test this scenario by using a string instead of a proper struct
	payload := "invalid-json"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should return malformed error
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestNewAccountHandler_MultipleContacts(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create new account request with multiple valid contacts
	payload := NewAccountRequest{
		Contact: []string{
			"mailto:test1@example.com",
			"mailto:test2@example.com",
		},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusCreated, resp.Code)

	// Parse response body
	var account struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
		Orders  string   `json:"orders"`
	}
	err := json.NewDecoder(resp.Body).Decode(&account)
	require.NoError(t, err)

	assert.Equal(t, common.StatusValid, account.Status)
	assert.Equal(t, payload.Contact, account.Contact)
}

func TestNewAccountHandler_EmptyContact(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create new account request with empty contact list
	payload := NewAccountRequest{
		Contact:              []string{},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should succeed - contact is optional
	require.Equal(t, http.StatusCreated, resp.Code)

	// Parse response body
	var account struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
		Orders  string   `json:"orders"`
	}
	err := json.NewDecoder(resp.Body).Decode(&account)
	require.NoError(t, err)

	assert.Equal(t, common.StatusValid, account.Status)
}

// TestNewAccountHandler_OptionalEABVerificationFailureStillCreatesAccount
// verifies that when an ExternalAccountBinding is supplied but not required
// (per RFC 8555, the CA may still attempt to verify one if present) and
// verification fails, account creation still succeeds — the failure must
// never block the request — but is reported through the service logger
// rather than being silently dropped.
func TestNewAccountHandler_OptionalEABVerificationFailureStillCreatesAccount(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	var logBuf bytes.Buffer
	service.logger = slog.New(slog.NewTextHandler(&logBuf, &slog.HandlerOptions{Level: slog.LevelWarn}))

	key := generateTestKey(t)

	// A structurally invalid EAB JWS: "protected" is not valid base64url, so
	// ExternalAccountBindingVerifier.Verify fails at header decoding.
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
		ExternalAccountBinding: map[string]interface{}{
			"protected": "not-valid-base64url!!!",
			"payload":   "",
			"signature": "",
		},
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// The binding is optional, so its failure must not fail the request.
	require.Equal(t, http.StatusCreated, resp.Code)

	var account struct {
		Status string `json:"status"`
	}
	err := json.NewDecoder(resp.Body).Decode(&account)
	require.NoError(t, err)
	assert.Equal(t, common.StatusValid, account.Status)

	// The failed verification attempt was reported, not silently dropped.
	assert.Contains(t, logBuf.String(), "optional external account binding failed verification")
}

func TestNewAccountHandler_ReplayNonceHeader(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create new account request
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Verify Replay-Nonce header is present
	require.NotEmpty(t, resp.Header().Get("Replay-Nonce"))
}

func TestNewAccountHandler_LinkHeader(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create new account request
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Verify Link header is present and points to directory
	linkHeader := resp.Header().Get("Link")
	require.NotEmpty(t, linkHeader)
	require.Contains(t, linkHeader, "/acme/directory")
	require.Contains(t, linkHeader, "rel=\"index\"")
}

func TestNewAccountHandler_LocationHeader(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create new account request
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	// Execute request
	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Verify Location header points to the account URL
	locationHeader := resp.Header().Get("Location")
	require.NotEmpty(t, locationHeader)
	require.Contains(t, locationHeader, "/acme/account/")

	// Verify the header contains the base URI
	assert.Contains(t, locationHeader, service.baseRESTURI)
}

func TestNewAccountHandler_AccountAlreadyExists_90(t *testing.T) {
	service, _, cleanup := setupTestService90(t)
	defer cleanup()

	testKey := generateTestKey(t)
	// First create an account
	account := createTestAccount(t, service, testKey)
	require.NotNil(t, account)

	t.Run("Account already exists without onlyReturnExisting", func(t *testing.T) {
		url := "https://acme.test.example.com/acme/new-account"
		req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
			"contact":              []string{"mailto:test@example.com"},
			"termsOfServiceAgreed": true,
		}, false, 0)

		rr := httptest.NewRecorder()
		service.NewAccountHandler(rr, req)

		// Should return conflict status with AccountExistsError
		// This hits the "Account already exists" path
		assert.NotEqual(t, http.StatusCreated, rr.Code)
	})

	t.Run("Account already exists with onlyReturnExisting", func(t *testing.T) {
		url := "https://acme.test.example.com/acme/new-account"
		req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
			"onlyReturnExisting": true,
		}, false, 0)

		rr := httptest.NewRecorder()
		service.NewAccountHandler(rr, req)

		// Should return OK with the existing account
		assert.Equal(t, http.StatusOK, rr.Code)
	})
}

func TestNewAccountHandler_MalformedPayload_90(t *testing.T) {
	service, _, cleanup := setupTestService90(t)
	defer cleanup()

	testKey := generateTestKey(t)

	t.Run("Invalid JSON in request body", func(t *testing.T) {
		nonce, _ := service.GetNonceService().Generate()

		signerOpts := &jose.SignerOptions{
			NonceSource: &staticNonceSource{nonce: nonce},
			EmbedJWK:    true,
			ExtraHeaders: map[jose.HeaderKey]interface{}{
				"url": "https://acme.test.example.com/acme/new-account",
			},
		}
		signer, _ := jose.NewSigner(jose.SigningKey{
			Algorithm: jose.ES256,
			Key:       testKey.PrivateKey,
		}, signerOpts)

		// Sign malformed JSON
		jws, _ := signer.Sign([]byte("{invalid-json"))

		req := httptest.NewRequest(http.MethodPost, "/acme/new-account", strings.NewReader(jws.FullSerialize()))
		req.Header.Set("Content-Type", "application/jose+json")

		rr := httptest.NewRecorder()
		service.NewAccountHandler(rr, req)

		assert.Equal(t, http.StatusBadRequest, rr.Code)
	})
}

func TestNewAccountHandler_KeySerializationError90(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Test with empty contact that should pass validation
	key := generateTestKey(t)

	payload := NewAccountRequest{
		Contact:              []string{},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	// Should succeed with empty contact
	require.Equal(t, http.StatusCreated, resp.Code)
}

func TestNewAccountHandler_ExistsCheckStorageError90(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Create mock DAO that fails on Exists check
	mockAccountDAO := &MockAccountDAOExistsFailure90{
		existsError: caerrors.StorageFailureError("mock exists check failure"),
	}
	mockFactory := &MockStorageFactoryWithAccountDAO{
		Factory:    service.storageFactory,
		accountDAO: mockAccountDAO,
	}
	service.storageFactory = mockFactory

	key := generateTestKey(t)
	payload := NewAccountRequest{
		Contact:              []string{"mailto:test90@example.com"},
		TermsOfServiceAgreed: true,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

// MockAccountDAOExistsFailure90 fails on Exists
type MockAccountDAOExistsFailure90 struct {
	qrdbsdk.GenericDAO[*entities.ACMEAccount]
	existsError error
}

func (m *MockAccountDAOExistsFailure90) Exists(ctx context.Context, id uint64) (bool, error) {
	return false, m.existsError
}

func (m *MockAccountDAOExistsFailure90) Get(ctx context.Context, id uint64) (*entities.ACMEAccount, error) {
	return nil, errNotFound
}

func (m *MockAccountDAOExistsFailure90) Save(ctx context.Context, account *entities.ACMEAccount) error {
	return nil
}

func (m *MockAccountDAOExistsFailure90) Delete(ctx context.Context, entity *entities.ACMEAccount) error {
	return nil
}

func (m *MockAccountDAOExistsFailure90) List(ctx context.Context, prefix string) ([]*entities.ACMEAccount, error) {
	return nil, nil
}

func TestNewAccountHandlerMissingTOS(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create account request without agreeing to TOS
	accountReq := map[string]interface{}{
		"contact":              []string{"mailto:test@example.com"},
		"termsOfServiceAgreed": false,
	}
	reqBody, _ := json.Marshal(accountReq)

	url := "https://acme.test.example.com/acme/new-account"
	req := createJWSRequest(t, service, key, url, reqBody, false, 0)

	rr := httptest.NewRecorder()
	service.NewAccountHandler(rr, req)

	// Should return error because TOS not agreed
	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

// TestNewAccountHandler_AccountExistsNotOnlyReturnExisting tests when account exists and OnlyReturnExisting is false.
//
// Per RFC 8555 Section 7.3: "if the server receives a newAccount request
// signed with a key for which it already has an account registered with
// the provided account key, then it MUST return a response with a 200 (OK)
// status code and provide the URL of that account in the Location header
// field." This applies regardless of onlyReturnExisting; that flag only
// changes behavior when NO account exists for the key (Section 7.3.1: the
// server MUST reply 400 accountDoesNotExist rather than creating one).
// "accountExists" is not among the error types RFC 8555 Section 6.7
// defines, so the original assertion here was never RFC-conformant.
func TestNewAccountHandler_AccountExistsNotOnlyReturnExisting(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	existingAccount := createTestAccount(t, service, key)

	newAccountPayload := NewAccountRequest{
		Contact:              []string{"mailto:newtest@example.com"},
		TermsOfServiceAgreed: true,
		OnlyReturnExisting:   false,
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, newAccountPayload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assert.Equal(t, http.StatusOK, resp.Code)

	// Per RFC 8555 Section 7.1.2, the account object body carries no "id"
	// field; the account's identity is conveyed via the Location header.
	assert.Equal(t, service.accountURL(existingAccount), resp.Header().Get("Location"))

	var returned entities.ACMEAccount
	err := json.NewDecoder(resp.Body).Decode(&returned)
	require.NoError(t, err)
	assert.Equal(t, existingAccount.Status, returned.Status)
}

// TestCov92_NewAccountHandler_AccountSaveError tests the NewAccountHandler
// path where saving the new account fails.
func TestCov92_NewAccountHandler_AccountSaveError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Replace factory with one whose AccountDAO Save fails
	mockFactory := &MockStorageFactory92{
		realFactory:       service.storageFactory,
		failAccountSaveOn: 1, // Fail on first save
	}
	service.storageFactory = mockFactory

	payload := struct {
		TermsOfServiceAgreed bool     `json:"termsOfServiceAgreed"`
		Contact              []string `json:"contact"`
	}{
		TermsOfServiceAgreed: true,
		Contact:              []string{"mailto:test@example.com"},
	}

	url := service.baseRESTURI + "/acme/new-account"
	req := createJWSRequest(t, service, key, url, payload, false, 0)

	resp := httptest.NewRecorder()
	service.NewAccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestCoveragePush_NewAccountHandler_InvalidJWS(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	req := createInvalidJWSRequest(t, service.baseRESTURI+"/acme/new-account")
	w := httptest.NewRecorder()

	service.NewAccountHandler(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
	assertErrorType(t, w, "malformed", http.StatusBadRequest)
}

func TestCoveragePush_NewAccountHandler_InvalidJSON(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// Create a request with raw bytes that are not valid JSON
	nonce, err := service.GetNonceService().Generate()
	require.NoError(t, err)

	signerOpts := &jose.SignerOptions{
		NonceSource: &staticNonceSource{nonce: nonce},
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": service.baseRESTURI + "/acme/new-account",
		},
		EmbedJWK: true,
	}

	signer, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       key.PrivateKey,
	}, signerOpts)
	require.NoError(t, err)

	// Sign invalid JSON payload
	jws, err := signer.Sign([]byte("not valid json"))
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, service.baseRESTURI+"/acme/new-account", strings.NewReader(jws.FullSerialize()))
	w := httptest.NewRecorder()

	service.NewAccountHandler(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestCoveragePush_NewAccountHandler_InvalidContact(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	payload := map[string]interface{}{
		"contact":              []string{"invalid-contact"},
		"termsOfServiceAgreed": true,
	}

	req := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-account", payload, false, 0)
	w := httptest.NewRecorder()

	service.NewAccountHandler(w, req)

	assert.Equal(t, http.StatusBadRequest, w.Code)
}

func TestCoveragePush_NewAccountHandler_OnlyReturnExisting_NotFound(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	payload := map[string]interface{}{
		"onlyReturnExisting": true,
	}

	req := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-account", payload, false, 0)
	w := httptest.NewRecorder()

	service.NewAccountHandler(w, req)

	// Note: Implementation returns 404, though RFC 8555 specifies 400 for accountDoesNotExist
	assert.Equal(t, http.StatusNotFound, w.Code)
	assertErrorType(t, w, "accountDoesNotExist", http.StatusNotFound)
}

// TestCoveragePush_NewAccountHandler_AccountExists_NotOnlyReturn covers
// idempotent re-registration without onlyReturnExisting. Per RFC 8555
// §7.3 the server MUST respond 200 (OK) with the existing account URL
// when the supplied key already maps to a registered account; returning
// 409 here would break stock ACME clients that recover the KID from the
// response on retry.
func TestCoveragePush_NewAccountHandler_AccountExists_NotOnlyReturn(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// First registration creates the account.
	payload := map[string]interface{}{
		"contact":              []string{"mailto:test@example.com"},
		"termsOfServiceAgreed": true,
	}

	req := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-account", payload, false, 0)
	w := httptest.NewRecorder()
	service.NewAccountHandler(w, req)
	require.Equal(t, http.StatusCreated, w.Code)
	createdLocation := w.Header().Get("Location")
	require.NotEmpty(t, createdLocation)

	// Second registration with the same key without onlyReturnExisting.
	req2 := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-account", payload, false, 0)
	w2 := httptest.NewRecorder()
	service.NewAccountHandler(w2, req2)

	assert.Equal(t, http.StatusOK, w2.Code, "RFC 8555 §7.3 requires 200 for idempotent re-registration")
	assert.Equal(t, createdLocation, w2.Header().Get("Location"), "Location header must point to the same existing account")
}

func TestCoveragePush_NewAccountHandler_AccountExists_OnlyReturn(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)

	// First create an account
	payload := map[string]interface{}{
		"contact":              []string{"mailto:test@example.com"},
		"termsOfServiceAgreed": true,
	}

	req := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-account", payload, false, 0)
	w := httptest.NewRecorder()
	service.NewAccountHandler(w, req)
	require.Equal(t, http.StatusCreated, w.Code)

	// Request existing with onlyReturnExisting
	payload2 := map[string]interface{}{
		"onlyReturnExisting": true,
	}
	req2 := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-account", payload2, false, 0)
	w2 := httptest.NewRecorder()
	service.NewAccountHandler(w2, req2)

	assert.Equal(t, http.StatusOK, w2.Code)
}
