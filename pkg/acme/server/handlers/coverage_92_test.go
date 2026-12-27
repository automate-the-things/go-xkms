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
	"encoding/base64"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/go-jose/go-jose/v4"
	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeyChangeHandler_AccountNotFoundInGet(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)

	url := fmt.Sprintf("%s/acme/key-change", service.baseRESTURI)

	ctx := context.Background()
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)
	err = accountDAO.Delete(ctx, account)
	require.NoError(t, err)

	req := createJWSRequest(t, service, testKey, url, json.RawMessage(`{}`), true, account.ID)
	rr := httptest.NewRecorder()

	service.KeyChangeHandler(rr, req)
	assert.Equal(t, http.StatusBadRequest, rr.Code)
}

func TestKeyChangeHandler_InvalidAccountStatus_92(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)

	ctx := context.Background()
	accountDAO, err := service.storageFactory.AccountDAO()
	require.NoError(t, err)
	account.Status = common.StatusInvalid
	err = accountDAO.Save(ctx, account)
	require.NoError(t, err)

	url := fmt.Sprintf("%s/acme/key-change", service.baseRESTURI)
	req := createJWSRequest(t, service, testKey, url, json.RawMessage(`{}`), true, account.ID)
	rr := httptest.NewRecorder()

	service.KeyChangeHandler(rr, req)
	assert.Contains(t, rr.Body.String(), "Invalid account")
}

func TestKeyChangeHandler_InvalidInnerJWS_92(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)

	url := fmt.Sprintf("%s/acme/key-change", service.baseRESTURI)

	req := createJWSRequest(t, service, testKey, url, json.RawMessage(`"not-a-jws"`), true, account.ID)
	rr := httptest.NewRecorder()

	service.KeyChangeHandler(rr, req)
	assert.NotEqual(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "Invalid inner JWS")
}

func TestKeyChangeHandler_InnerURLMismatch_92(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)
	newKey := generateTestKey(t)

	url := fmt.Sprintf("%s/acme/key-change", service.baseRESTURI)

	innerPayload := KeyChangeRequest{
		AccountURL: account.URL,
		OldKey:     map[string]interface{}{"kty": "EC"},
	}
	innerPayloadBytes, err := json.Marshal(innerPayload)
	require.NoError(t, err)

	innerSignerOpts := &jose.SignerOptions{
		EmbedJWK: true,
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": "https://wrong.example.com/acme/key-change",
		},
	}
	innerSigner, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       newKey.PrivateKey,
	}, innerSignerOpts)
	require.NoError(t, err)

	innerJWS, err := innerSigner.Sign(innerPayloadBytes)
	require.NoError(t, err)

	req := createJWSRequest(t, service, testKey, url, json.RawMessage(innerJWS.FullSerialize()), true, account.ID)
	rr := httptest.NewRecorder()

	service.KeyChangeHandler(rr, req)
	assert.NotEqual(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "URL")
}

func TestKeyChangeHandler_AccountURLMismatch_Cover(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)
	newKey := generateTestKey(t)

	url := fmt.Sprintf("%s/acme/key-change", service.baseRESTURI)

	oldKeyJWK := &jose.JSONWebKey{Key: testKey.PublicKey}
	oldKeyJSON, err := oldKeyJWK.MarshalJSON()
	require.NoError(t, err)
	var oldKeyMap map[string]interface{}
	err = json.Unmarshal(oldKeyJSON, &oldKeyMap)
	require.NoError(t, err)

	innerPayload := KeyChangeRequest{
		AccountURL: "https://acme.test.example.com/acme/account/99999",
		OldKey:     oldKeyMap,
	}
	innerPayloadBytes, err := json.Marshal(innerPayload)
	require.NoError(t, err)

	innerSignerOpts := &jose.SignerOptions{
		EmbedJWK: true,
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": url,
		},
	}
	innerSigner, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       newKey.PrivateKey,
	}, innerSignerOpts)
	require.NoError(t, err)

	innerJWS, err := innerSigner.Sign(innerPayloadBytes)
	require.NoError(t, err)

	req := createJWSRequest(t, service, testKey, url, json.RawMessage(innerJWS.FullSerialize()), true, account.ID)
	rr := httptest.NewRecorder()

	service.KeyChangeHandler(rr, req)
	assert.NotEqual(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "Account URL")
}

func TestKeyChangeHandler_OldKeyMismatch_92(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)
	newKey := generateTestKey(t)

	url := fmt.Sprintf("%s/acme/key-change", service.baseRESTURI)

	differentKey := generateTestKey(t)
	differentJWK := &jose.JSONWebKey{Key: differentKey.PublicKey}
	differentJSON, err := differentJWK.MarshalJSON()
	require.NoError(t, err)
	var differentKeyMap map[string]interface{}
	err = json.Unmarshal(differentJSON, &differentKeyMap)
	require.NoError(t, err)

	innerPayload := KeyChangeRequest{
		AccountURL: account.URL,
		OldKey:     differentKeyMap,
	}
	innerPayloadBytes, err := json.Marshal(innerPayload)
	require.NoError(t, err)

	innerSignerOpts := &jose.SignerOptions{
		EmbedJWK: true,
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": url,
		},
	}
	innerSigner, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       newKey.PrivateKey,
	}, innerSignerOpts)
	require.NoError(t, err)

	innerJWS, err := innerSigner.Sign(innerPayloadBytes)
	require.NoError(t, err)

	req := createJWSRequest(t, service, testKey, url, json.RawMessage(innerJWS.FullSerialize()), true, account.ID)
	rr := httptest.NewRecorder()

	service.KeyChangeHandler(rr, req)
	assert.NotEqual(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "Old key does not match")
}

func TestKeyChangeHandler_NewKeySameAsCurrent_Cover(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)

	url := fmt.Sprintf("%s/acme/key-change", service.baseRESTURI)

	oldKeyJWK := &jose.JSONWebKey{Key: testKey.PublicKey}
	oldKeyJSON, err := oldKeyJWK.MarshalJSON()
	require.NoError(t, err)
	var oldKeyMap map[string]interface{}
	err = json.Unmarshal(oldKeyJSON, &oldKeyMap)
	require.NoError(t, err)

	innerPayload := KeyChangeRequest{
		AccountURL: account.URL,
		OldKey:     oldKeyMap,
	}
	innerPayloadBytes, err := json.Marshal(innerPayload)
	require.NoError(t, err)

	innerSignerOpts := &jose.SignerOptions{
		EmbedJWK: true,
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": url,
		},
	}
	innerSigner, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       testKey.PrivateKey,
	}, innerSignerOpts)
	require.NoError(t, err)

	innerJWS, err := innerSigner.Sign(innerPayloadBytes)
	require.NoError(t, err)

	req := createJWSRequest(t, service, testKey, url, json.RawMessage(innerJWS.FullSerialize()), true, account.ID)
	rr := httptest.NewRecorder()

	service.KeyChangeHandler(rr, req)
	assert.NotEqual(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "same as the current key")
}

func TestKeyChangeHandler_ConflictWithExistingAccount(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)

	otherKey := generateTestKey(t)
	createTestAccount(t, service, otherKey)

	url := fmt.Sprintf("%s/acme/key-change", service.baseRESTURI)

	oldKeyJWK := &jose.JSONWebKey{Key: testKey.PublicKey}
	oldKeyJSON, err := oldKeyJWK.MarshalJSON()
	require.NoError(t, err)
	var oldKeyMap map[string]interface{}
	err = json.Unmarshal(oldKeyJSON, &oldKeyMap)
	require.NoError(t, err)

	innerPayload := KeyChangeRequest{
		AccountURL: account.URL,
		OldKey:     oldKeyMap,
	}
	innerPayloadBytes, err := json.Marshal(innerPayload)
	require.NoError(t, err)

	innerSignerOpts := &jose.SignerOptions{
		EmbedJWK: true,
		ExtraHeaders: map[jose.HeaderKey]interface{}{
			"url": url,
		},
	}
	innerSigner, err := jose.NewSigner(jose.SigningKey{
		Algorithm: jose.ES256,
		Key:       otherKey.PrivateKey,
	}, innerSignerOpts)
	require.NoError(t, err)

	innerJWS, err := innerSigner.Sign(innerPayloadBytes)
	require.NoError(t, err)

	req := createJWSRequest(t, service, testKey, url, json.RawMessage(innerJWS.FullSerialize()), true, account.ID)
	rr := httptest.NewRecorder()

	service.KeyChangeHandler(rr, req)
	assert.Equal(t, http.StatusConflict, rr.Code)
	assert.Contains(t, rr.Body.String(), "already exists")
}

func TestOrderFinalizeHandler_InvalidCSRNotTCG(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)

	createTestAuthorization(t, service, account, order,
		entities.ACMEIdentifier{Type: "dns", Value: "example.com"},
		[]string{"http-01"})

	order.Status = common.StatusReady
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	invalidCSR := base64.RawURLEncoding.EncodeToString([]byte("not-a-valid-csr-bytes"))

	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"csr": invalidCSR,
	}, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})
	rr := httptest.NewRecorder()

	service.OrderFinalizeHandler(rr, req)
	assert.NotEqual(t, http.StatusOK, rr.Code)
	assert.Contains(t, rr.Body.String(), "Invalid CSR")
}

func TestOrderFinalizeHandler_WrongAccountOwnership(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()

	testKey := generateTestKey(t)
	account := createTestAccount(t, service, testKey)

	otherKey := generateTestKey(t)
	otherAccount := createTestAccount(t, service, otherKey)

	order := createTestOrderSimple(t, service, otherAccount.ID)
	order.Status = common.StatusReady
	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(otherAccount.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, testKey, url, map[string]interface{}{
		"csr": base64.RawURLEncoding.EncodeToString([]byte("dummy")),
	}, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})
	rr := httptest.NewRecorder()

	service.OrderFinalizeHandler(rr, req)
	assert.NotEqual(t, http.StatusOK, rr.Code)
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
