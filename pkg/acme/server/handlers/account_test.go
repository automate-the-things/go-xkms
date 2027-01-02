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
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestAccountHandler_GetAccount(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// GET account with POST-as-GET (empty payload)
	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)
	require.Equal(t, "application/json", resp.Header().Get("Content-Type"))

	// Parse response
	var accountResp struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
		Orders  string   `json:"orders"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)

	assert.Equal(t, account.Status, accountResp.Status)
	assert.Equal(t, account.Contact, accountResp.Contact)
}

func TestAccountHandler_UpdateContact(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Update contact
	payload := AccountRequest{
		Contact: []string{"mailto:updated@example.com"},
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)

	// Parse response
	var accountResp struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
		Orders  string   `json:"orders"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)

	assert.Equal(t, payload.Contact, accountResp.Contact)
}

func TestAccountHandler_DeactivateAccount(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Deactivate account
	payload := AccountRequest{
		Status: common.StatusDeactivated,
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)

	// Parse response
	var accountResp struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
		Orders  string   `json:"orders"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)

	assert.Equal(t, common.StatusDeactivated, accountResp.Status)
}

func TestAccountHandler_DeactivateAlreadyDeactivated(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// First deactivation
	payload := AccountRequest{
		Status: common.StatusDeactivated,
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)
	require.Equal(t, http.StatusOK, resp.Code)

	// Try to deactivate again
	req2 := createJWSRequest(t, service, key, url, payload, true, account.ID)
	resp2 := httptest.NewRecorder()
	service.AccountHandler(resp2, req2)

	// Should return malformed error
	assertErrorType(t, resp2, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestAccountHandler_InvalidContactUpdate(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Try to update with invalid contact
	payload := AccountRequest{
		Contact: []string{"tel:+1-555-1234"}, // Unsupported scheme
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should return unsupportedContact error
	assertErrorType(t, resp, common.ErrTypeUnsupportedContact, http.StatusBadRequest)
}

func TestAccountHandler_InvalidStatus(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Try to set invalid status
	payload := AccountRequest{
		Status: "invalid-status",
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should return malformed error
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestAccountHandler_MalformedJWS(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	url := service.baseRESTURI + "/acme/account/123"
	req := createInvalidJWSRequest(t, url)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should return malformed error
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestAccountHandler_ReplayNonceHeader(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// GET account
	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Verify Replay-Nonce header is present
	require.NotEmpty(t, resp.Header().Get("Replay-Nonce"))
}

// Tests from account_additional_test.go

func TestAccountHandler_UpdateContactAndStatus(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Update both contact and status
	payload := AccountRequest{
		Status:  common.StatusDeactivated,
		Contact: []string{"mailto:new@example.com"},
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)

	// Parse response
	var accountResp struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)

	// Both should be updated
	assert.Equal(t, common.StatusDeactivated, accountResp.Status)
	assert.Equal(t, []string{"mailto:new@example.com"}, accountResp.Contact)
}

func TestAccountHandler_RFC8555_Compliance(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// GET account
	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)

	// RFC 8555 Section 6.1: Response MUST include Content-Type application/json
	assert.Equal(t, "application/json", resp.Header().Get("Content-Type"))

	// RFC 8555 Section 6.5: Response MUST include Replay-Nonce header
	replayNonce := resp.Header().Get("Replay-Nonce")
	require.NotEmpty(t, replayNonce, "RFC 8555 Section 6.5: Replay-Nonce header MUST be present")

	// RFC 8555 Section 6.1: Response MUST include Link header with rel="index"
	linkHeader := resp.Header().Get("Link")
	require.NotEmpty(t, linkHeader, "RFC 8555 Section 6.1: Link header MUST be present")
	assert.Contains(t, linkHeader, "rel=\"index\"", "Link header must have rel=\"index\"")

	// RFC 8555 Section 7.3: Account response MUST include status
	var accountResp struct {
		Status string `json:"status"`
		Orders string `json:"orders"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)
	require.NotEmpty(t, accountResp.Status, "RFC 8555 Section 7.3: status field is required")
	require.NotEmpty(t, accountResp.Orders, "RFC 8555 Section 7.3: orders field is required")
}

// An account stored with the orders URL no route serves (#3938) is answered
// with the served one, both when it is read and when its key registers again.
func TestAccountHandler_StoredOrdersURLIsNotAnswered(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	account.Orders = fmt.Sprintf("%s/acme/account/%d/orders", service.baseRESTURI, account.ID)
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)
	require.NoError(t, accountDAO.Save(context.Background(), account))
	want := fmt.Sprintf("%s/acme/orders/%d", service.baseRESTURI, account.ID)

	ordersOf := func(resp *httptest.ResponseRecorder) string {
		t.Helper()
		require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
		var body struct {
			Orders string `json:"orders"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		return body.Orders
	}

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, createJWSRequest(t, service, key, account.URL, nil, true, account.ID))
	assert.Equal(t, want, ordersOf(resp))

	resp = httptest.NewRecorder()
	service.NewAccountHandler(resp, createJWSRequest(t, service, key,
		service.baseRESTURI+"/acme/new-account", NewAccountRequest{TermsOfServiceAgreed: true}, false, 0))
	assert.Equal(t, want, ordersOf(resp))
}

func TestAccountHandler_MultipleContactURLs(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Update with multiple contacts
	payload := AccountRequest{
		Contact: []string{
			"mailto:admin@example.com",
			"mailto:security@example.com",
			"mailto:ops@example.com",
		},
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)

	// Parse response
	var accountResp struct {
		Contact []string `json:"contact"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)

	assert.Equal(t, 3, len(accountResp.Contact))
	assert.Equal(t, payload.Contact, accountResp.Contact)
}

func TestAccountHandler_UpdateStatusOnly(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Update only status (no contact field)
	payload := AccountRequest{
		Status: common.StatusDeactivated,
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)

	// Parse response
	var accountResp struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)

	assert.Equal(t, common.StatusDeactivated, accountResp.Status)
	// Contact should remain unchanged (original value)
	assert.Equal(t, account.Contact, accountResp.Contact)
}

func TestAccountHandler_UpdateContactOnly(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Update only contact (no status field)
	newContact := []string{"mailto:newcontact@example.com"}
	payload := AccountRequest{
		Contact: newContact,
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code)

	// Parse response
	var accountResp struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)

	assert.Equal(t, newContact, accountResp.Contact)
	// Status should remain unchanged (valid)
	assert.Equal(t, common.StatusValid, accountResp.Status)
}

func TestAccountHandler_InvalidMailtoFormat(t *testing.T) {
	testCases := []struct {
		name    string
		contact string
	}{
		{
			name:    "mailto with hfields",
			contact: "mailto:test@example.com?subject=test",
		},
		{
			name:    "mailto with multiple addresses",
			contact: "mailto:test1@example.com,test2@example.com",
		},
		{
			name:    "mailto with invalid email",
			contact: "mailto:invalid-email",
		},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()

			key := generateTestKey(t)
			account := createTestAccount(t, service, key)

			payload := AccountRequest{
				Contact: []string{tc.contact},
			}

			url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
			req := createJWSRequest(t, service, key, url, payload, true, account.ID)

			// Execute request
			resp := httptest.NewRecorder()
			service.AccountHandler(resp, req)

			// Should return error
			require.Equal(t, http.StatusBadRequest, resp.Code)
		})
	}
}

// Tests from account_error_paths_test.go

func TestAccountHandler_ParseKID_Error(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	// Create invalid JWS request (malformed body)
	url := service.baseRESTURI + "/acme/account/123"
	req := httptest.NewRequest(http.MethodPost, url, bytes.NewBufferString("invalid-jws-content"))
	req.Header.Set("Content-Type", "application/jose+json")

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should return malformed error from parseKID failure
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestAccountHandler_AccountDAO_SuccessPath(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// POST-as-GET request
	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should succeed - this exercises the AccountDAO creation path
	require.Equal(t, http.StatusOK, resp.Code)
}

func TestAccountHandler_UnmarshalPayload_Error(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create request with payload that's not valid JSON for AccountRequest
	// Using a raw string instead of a struct will create invalid JSON
	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, "invalid-json-structure", true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should return malformed error
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestAccountHandler_InvalidContact_UnsupportedScheme(t *testing.T) {
	testCases := []struct {
		name    string
		contact string
	}{
		{name: "tel scheme", contact: "tel:+1-555-1234"},
		{name: "http scheme", contact: "http://example.com"},
		{name: "https scheme", contact: "https://example.com"},
		{name: "ftp scheme", contact: "ftp://example.com"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()

			key := generateTestKey(t)
			account := createTestAccount(t, service, key)

			payload := AccountRequest{
				Contact: []string{tc.contact},
			}

			url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
			req := createJWSRequest(t, service, key, url, payload, true, account.ID)

			// Execute request
			resp := httptest.NewRecorder()
			service.AccountHandler(resp, req)

			// Should return unsupportedContact error
			assertErrorType(t, resp, common.ErrTypeUnsupportedContact, http.StatusBadRequest)
		})
	}
}

func TestAccountHandler_InvalidContact_Validation(t *testing.T) {
	testCases := []struct {
		name    string
		contact string
	}{
		{name: "invalid email", contact: "mailto:not-an-email"},
		{name: "email with hfields", contact: "mailto:test@example.com?subject=test"},
		{name: "multiple addresses", contact: "mailto:test1@example.com,test2@example.com"},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()

			key := generateTestKey(t)
			account := createTestAccount(t, service, key)

			payload := AccountRequest{
				Contact: []string{tc.contact},
			}

			url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
			req := createJWSRequest(t, service, key, url, payload, true, account.ID)

			// Execute request
			resp := httptest.NewRecorder()
			service.AccountHandler(resp, req)

			// Should return invalidContact error
			assertErrorType(t, resp, common.ErrTypeInvalidContact, http.StatusBadRequest)
		})
	}
}

func TestAccountHandler_InvalidStatus_NotDeactivated(t *testing.T) {
	testCases := []struct {
		name   string
		status string
	}{
		{name: "valid status", status: common.StatusValid},
		{name: "pending status", status: common.StatusPending},
		{name: "invalid status", status: "invalid"},
		{name: "revoked status", status: common.StatusRevoked},
	}

	for _, tc := range testCases {
		t.Run(tc.name, func(t *testing.T) {
			service, _, cleanup := setupTestService(t)
			defer cleanup()

			key := generateTestKey(t)
			account := createTestAccount(t, service, key)

			payload := AccountRequest{
				Status: tc.status,
			}

			url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
			req := createJWSRequest(t, service, key, url, payload, true, account.ID)

			// Execute request
			resp := httptest.NewRecorder()
			service.AccountHandler(resp, req)

			// Only StatusDeactivated is valid, all others should fail
			assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
		})
	}
}

func TestAccountHandler_SaveAccount_Success(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Update contact
	payload := AccountRequest{
		Contact: []string{"mailto:updated@example.com"},
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should succeed
	require.Equal(t, http.StatusOK, resp.Code)

	// Verify the account was actually saved
	ctx := context.Background()
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)

	savedAccount, err := accountDAO.Get(ctx, account.ID)
	require.NoError(t, err)
	assert.Equal(t, payload.Contact, savedAccount.Contact)
}

func TestAccountHandler_EmptyPayload_PostAsGet(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// POST-as-GET: nil payload
	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should succeed and return account details
	require.Equal(t, http.StatusOK, resp.Code)

	// Verify response contains account data
	var accountResp struct {
		Status  string   `json:"status"`
		Contact []string `json:"contact"`
	}
	err := json.NewDecoder(resp.Body).Decode(&accountResp)
	require.NoError(t, err)
	assert.Equal(t, account.Status, accountResp.Status)
}

func TestAccountHandler_OnlyStatusChange(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	originalContact := account.Contact

	// Deactivate account without changing contact
	payload := AccountRequest{
		Status: common.StatusDeactivated,
		// Contact is nil, should not change
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should succeed
	require.Equal(t, http.StatusOK, resp.Code)

	// Verify only status changed
	ctx := context.Background()
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)

	updatedAccount, err := accountDAO.Get(ctx, account.ID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusDeactivated, updatedAccount.Status)
	assert.Equal(t, originalContact, updatedAccount.Contact)
}

func TestAccountHandler_OnlyContactChange(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Update contact without changing status
	payload := AccountRequest{
		Contact: []string{"mailto:newcontact@example.com"},
		// Status is empty string, should not change
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should succeed
	require.Equal(t, http.StatusOK, resp.Code)

	// Verify only contact changed
	ctx := context.Background()
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)

	updatedAccount, err := accountDAO.Get(ctx, account.ID)
	require.NoError(t, err)
	assert.Equal(t, payload.Contact, updatedAccount.Contact)
	assert.Equal(t, common.StatusValid, updatedAccount.Status) // Should remain valid
}

func TestAccountHandler_BothStatusAndContact(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Update both status and contact
	payload := AccountRequest{
		Status:  common.StatusDeactivated,
		Contact: []string{"mailto:final@example.com"},
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	// Execute request
	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// Should succeed
	require.Equal(t, http.StatusOK, resp.Code)

	// Verify both changed
	ctx := context.Background()
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)

	updatedAccount, err := accountDAO.Get(ctx, account.ID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusDeactivated, updatedAccount.Status)
	assert.Equal(t, payload.Contact, updatedAccount.Contact)
}

func TestAccountHandler_UpdateContacts_90(t *testing.T) {
	service, _, cleanup := setupTestService90(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)

	t.Run("Update contacts with valid email", func(t *testing.T) {
		url := fmt.Sprintf("https://acme.test.example.com/acme/account/%d", account.ID)
		req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
			"contact": []string{"mailto:newemail@example.com"},
		}, true, account.ID)

		rr := httptest.NewRecorder()
		service.AccountHandler(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
	})

	t.Run("Empty update returns current account", func(t *testing.T) {
		url := fmt.Sprintf("https://acme.test.example.com/acme/account/%d", account.ID)
		// Empty payload - just returns current account info
		req := createJWSRequest(t, service, testKey, url, map[string]interface{}{}, true, account.ID)

		rr := httptest.NewRecorder()
		service.AccountHandler(rr, req)

		assert.Equal(t, http.StatusOK, rr.Code)
	})
}

// MockAccountDAOFailingSave returns errors on Save operations
type MockAccountDAOFailingSave struct {
	qrdbsdk.GenericDAO[*entities.ACMEAccount]
	account  *entities.ACMEAccount
	saveErr  error
	getCalls int
}

func (m *MockAccountDAOFailingSave) Get(ctx context.Context, id uint64) (*entities.ACMEAccount, error) {
	m.getCalls++
	return m.account, nil
}

func (m *MockAccountDAOFailingSave) Save(ctx context.Context, account *entities.ACMEAccount) error {
	return m.saveErr
}

func (m *MockAccountDAOFailingSave) Exists(ctx context.Context, id uint64) (bool, error) {
	return true, nil
}

func (m *MockAccountDAOFailingSave) Delete(ctx context.Context, entity *entities.ACMEAccount) error {
	return nil
}

func (m *MockAccountDAOFailingSave) List(ctx context.Context, prefix string) ([]*entities.ACMEAccount, error) {
	return []*entities.ACMEAccount{m.account}, nil
}

func TestAccountHandler_AccountDAOCreationFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Replace factory with failing one after account creation
	mockFactory := &MockStorageFactoryWithAccountDAO{
		Factory:       service.storageFactory,
		failAccountDA: true,
	}
	service.storageFactory = mockFactory

	url := fmt.Sprintf("%s/acme/account/%d", service.baseRESTURI, account.ID)
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	// parseKID calls AccountDAO first, so when it fails, we get MalformedError not ServerInternal
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestAccountHandler_SaveFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create mock DAO that fails on save
	mockAccountDAO := &MockAccountDAOFailingSave{
		account: account,
		saveErr: caerrors.StorageFailureError("mock save error"),
	}
	mockFactory := &MockStorageFactoryWithAccountDAO{
		Factory:    service.storageFactory,
		accountDAO: mockAccountDAO,
	}
	service.storageFactory = mockFactory

	// Send status update to trigger save
	payload := AccountRequest{
		Status: common.StatusDeactivated,
	}

	url := fmt.Sprintf("%s/acme/account/%d", service.baseRESTURI, account.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestAccountHandler_ContactUpdateSaveFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	mockAccountDAO := &MockAccountDAOFailingSave{
		account: account,
		saveErr: caerrors.StorageFailureError("mock save error on contact update"),
	}
	mockFactory := &MockStorageFactoryWithAccountDAO{
		Factory:    service.storageFactory,
		accountDAO: mockAccountDAO,
	}
	service.storageFactory = mockFactory

	payload := AccountRequest{
		Contact: []string{"mailto:updated@example.com"},
	}

	url := fmt.Sprintf("%s/acme/account/%d", service.baseRESTURI, account.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

func TestAccountHandler_NonceGenerationFailure(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Set failing nonce generator
	service.SetNonceGenerator(func() (string, error) {
		return "", caerrors.InternalServerError("mock nonce generation failure")
	})

	url := fmt.Sprintf("%s/acme/account/%d", service.baseRESTURI, account.ID)
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}

// TestAccountHandlerDeactivated tests accessing a deactivated account
func TestAccountHandlerDeactivated(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Deactivate the account
	ctx := context.Background()
	accountDAO, _ := service.storageFactory.AccountDAO()
	account.Status = "deactivated"
	accountDAO.Save(ctx, account)

	// Try to access account
	url := "https://acme.test.example.com/acme/account/" + formatAccountID(account.ID)
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	rr := httptest.NewRecorder()
	service.AccountHandler(rr, req)

	// AccountHandler returns 400 (MalformedError) for deactivated accounts
	// because parseKID returns ErrAccountDeactivated which triggers a generic error
	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestAccountHandlerInvalidStatus(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Try to set invalid status
	accountReq := map[string]interface{}{
		"status": "invalid-status",
	}
	reqBody, _ := json.Marshal(accountReq)

	url := "https://acme.test.example.com/acme/account/" + fmt.Sprintf("%d", account.ID)
	req := createJWSRequest(t, service, key, url, reqBody, true, account.ID)

	rr := httptest.NewRecorder()
	service.AccountHandler(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestAccountHandlerInvalidContact(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Try to set invalid contact URL (not mailto:)
	accountReq := map[string]interface{}{
		"contact": []string{"http://invalid-contact.com"},
	}
	reqBody, _ := json.Marshal(accountReq)

	url := "https://acme.test.example.com/acme/account/" + fmt.Sprintf("%d", account.ID)
	req := createJWSRequest(t, service, key, url, reqBody, true, account.ID)

	rr := httptest.NewRecorder()
	service.AccountHandler(rr, req)

	// Should reject invalid contact URL format
	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestAccountHandlerAlreadyDeactivated(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// First deactivate
	ctx := context.Background()
	accountDAO, _ := service.storageFactory.AccountDAO()
	account.Status = common.StatusDeactivated
	accountDAO.Save(ctx, account)

	// Try to deactivate again - parseKID will return error since account is deactivated
	accountReq := map[string]interface{}{
		"status": common.StatusDeactivated,
	}
	reqBody, _ := json.Marshal(accountReq)

	url := "https://acme.test.example.com/acme/account/" + fmt.Sprintf("%d", account.ID)
	req := createJWSRequest(t, service, key, url, reqBody, true, account.ID)

	rr := httptest.NewRecorder()
	service.AccountHandler(rr, req)

	// Should fail since account is deactivated (parseKID returns error)
	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestAccountHandlerPostAsGet(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Post-as-get (empty payload)
	url := "https://acme.test.example.com/acme/account/" + fmt.Sprintf("%d", account.ID)
	req := createJWSRequest(t, service, key, url, nil, true, account.ID)

	rr := httptest.NewRecorder()
	service.AccountHandler(rr, req)

	assert.Equal(t, http.StatusOK, rr.Code)
}

func TestAccountHandlerInvalidJSON(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	url := "https://acme.test.example.com/acme/account/" + fmt.Sprintf("%d", account.ID)
	req := createJWSRequest(t, service, key, url, []byte("not json"), true, account.ID)

	rr := httptest.NewRecorder()
	service.AccountHandler(rr, req)

	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

// TestAccountHandler_InvalidStatusValue tests AccountHandler with invalid status value
func TestAccountHandler_InvalidStatusValue(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	accountUpdatePayload := AccountRequest{
		Status: "invalid-status",
	}

	url := fmt.Sprintf("%s/acme/account/%d", service.baseRESTURI, account.ID)
	req := createJWSRequest(t, service, key, url, accountUpdatePayload, true, account.ID)

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

// TestAccountHandler_ContactUpdateWithInvalidURL tests AccountHandler with invalid contact URL
func TestAccountHandler_ContactUpdateWithInvalidURL(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	accountUpdatePayload := AccountRequest{
		Contact: []string{"not-a-valid-mailto-url"},
	}

	url := fmt.Sprintf("%s/acme/account/%d", service.baseRESTURI, account.ID)
	req := createJWSRequest(t, service, key, url, accountUpdatePayload, true, account.ID)

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	assert.Equal(t, http.StatusBadRequest, resp.Code)
}

// TestAccountHandler_DeactivateSuccess tests successful account deactivation
func TestAccountHandler_DeactivateSuccess(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	accountUpdatePayload := AccountRequest{
		Status: common.StatusDeactivated,
	}

	url := fmt.Sprintf("%s/acme/account/%d", service.baseRESTURI, account.ID)
	req := createJWSRequest(t, service, key, url, accountUpdatePayload, true, account.ID)

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	assert.Equal(t, http.StatusOK, resp.Code)

	var respAccount entities.ACMEAccount
	err := json.NewDecoder(resp.Body).Decode(&respAccount)
	require.NoError(t, err)
	assert.Equal(t, common.StatusDeactivated, respAccount.Status)
}

// TestCov92_AccountHandler_AccountDAOCreationError tests the AccountHandler
// path where AccountDAO creation fails.
func TestCov92_AccountHandler_AccountDAOCreationError(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Replace factory with one that fails AccountDAO on 2nd call (1st is parseKID)
	mockFactory := &MockStorageFactory92AccountDAOFail{
		realFactory: service.storageFactory,
		failOnCall:  2,
	}
	service.storageFactory = mockFactory

	payload := AccountRequest{
		Contact: []string{"mailto:updated@example.com"},
	}

	url := service.baseRESTURI + "/acme/account/" + string(rune(account.ID))
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)

	resp := httptest.NewRecorder()
	service.AccountHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeServerInternal, http.StatusInternalServerError)
}
