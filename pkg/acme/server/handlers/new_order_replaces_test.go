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
	"net"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"
	"time"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
)

// replacesPredecessor stores a certificate issued to accountID by a valid
// order for identifiers, as finalize leaves them, and returns its RFC 9773
// certificate identifier.
func replacesPredecessor(t *testing.T, service *RestService, accountID uint64, serial int64, identifiers []entities.ACMEIdentifier) string {
	t.Helper()
	now := time.Now()
	leaf := renewalInfoTestCert(t, service, serial, "", now.Add(-time.Hour), now.Add(90*24*time.Hour))
	certID, err := common.NewCertID(leaf)
	require.NoError(t, err)

	orderDAO, err := service.storageFactory.OrderDAO(accountID)
	require.NoError(t, err)
	orderID, err := GenerateID()
	require.NoError(t, err)
	require.NoError(t, orderDAO.Save(context.Background(), &entities.ACMEOrder{
		ID:          orderID,
		AccountID:   accountID,
		Status:      common.StatusValid,
		Identifiers: identifiers,
		Certificate: service.baseRESTURI + "/acme/cert/" + leaf.SerialNumber.Text(16),
		URL:         fmt.Sprintf("%s/acme/order/%d", service.baseRESTURI, orderID),
	}))
	return certID.String()
}

// replacesService is a test service whose dns-01 challenges always validate.
func replacesService(t *testing.T) *RestService {
	t.Helper()
	service, _, cleanup := setupTestService(t)
	t.Cleanup(cleanup)
	service.challengeMap["dns-01"] = func(resolver *net.Resolver, ca common.CertificateAuthority, authzValue, challengePort, challengeToken, expectedKeyAuth string) error {
		return nil
	}
	return service
}

// postReplacesOrder sends a newOrder for identifiers with replaces as key's
// account.
func postReplacesOrder(t *testing.T, service *RestService, key *TestKey, accountID uint64, replaces string, identifiers ...string) *httptest.ResponseRecorder {
	t.Helper()
	ids := make([]entities.ACMEIdentifier, 0, len(identifiers))
	for _, v := range identifiers {
		ids = append(ids, entities.ACMEIdentifier{Type: common.AuthzTypeDNS, Value: v})
	}
	req := createJWSRequest(t, service, key, service.baseRESTURI+"/acme/new-order",
		NewOrderRequest{Identifiers: ids, Replaces: replaces}, true, accountID)
	resp := httptest.NewRecorder()
	service.NewOrderHandler(resp, req)
	return resp
}

// accountOrders lists every stored order of accountID.
func accountOrders(t *testing.T, service *RestService, accountID uint64) []*entities.ACMEOrder {
	t.Helper()
	orderDAO, err := service.storageFactory.OrderDAO(accountID)
	require.NoError(t, err)
	var orders []*entities.ACMEOrder
	require.NoError(t, orderDAO.ForEachPage(context.Background(), qrdbsdk.PageQuery{PageSize: 1000}, func(page qrdbsdk.PageResult[*entities.ACMEOrder]) error {
		orders = append(orders, page.Entities...)
		return nil
	}))
	return orders
}

// problemDetail asserts resp is a problem of errType with status and
// returns its detail.
func problemDetail(t *testing.T, resp *httptest.ResponseRecorder, errType string, status int) string {
	t.Helper()
	require.Equal(t, status, resp.Code, resp.Body.String())
	var problem struct {
		Type   string `json:"type"`
		Detail string `json:"detail"`
	}
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &problem))
	require.Equal(t, "urn:ietf:params:acme:error:"+errType, problem.Type)
	return problem.Detail
}

var leafIdentifiers = []entities.ACMEIdentifier{{Type: common.AuthzTypeDNS, Value: "leaf.example.com"}}

func TestNewOrder_Replaces(t *testing.T) {
	t.Run("a certificate of the same account is replaced", func(t *testing.T) {
		service := replacesService(t)
		key := generateTestKey(t)
		account := createTestAccount(t, service, key)
		certID := replacesPredecessor(t, service, account.ID, 0x5151, leafIdentifiers)

		resp := postReplacesOrder(t, service, key, account.ID, certID, "other.example.com", "leaf.example.com")
		require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
		var body struct {
			Replaces string `json:"replaces"`
		}
		require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
		assert.Equal(t, certID, body.Replaces)

		var stored *entities.ACMEOrder
		for _, o := range accountOrders(t, service, account.ID) {
			if o.Status == common.StatusPending {
				stored = o
			}
		}
		require.NotNil(t, stored)
		assert.Equal(t, certID, stored.Replaces)
	})

	t.Run("another account's certificate answers as an unknown one", func(t *testing.T) {
		service := replacesService(t)
		ownerKey := generateTestKey(t)
		owner := createTestAccount(t, service, ownerKey)
		certID := replacesPredecessor(t, service, owner.ID, 0x5252, leafIdentifiers)

		key := generateTestKey(t)
		account := createTestAccount(t, service, key)
		foreign := postReplacesOrder(t, service, key, account.ID, certID, "leaf.example.com")
		foreignDetail := problemDetail(t, foreign, common.ErrTypeMalformedError, http.StatusBadRequest)
		parsed, err := common.ParseCertID(certID)
		require.NoError(t, err)
		parsed.Serial = big.NewInt(0x5353)
		unknown := postReplacesOrder(t, service, key, account.ID, parsed.String(), "leaf.example.com")
		unknownDetail := problemDetail(t, unknown, common.ErrTypeMalformedError, http.StatusBadRequest)
		assert.Equal(t, foreignDetail, unknownDetail)
		assert.Equal(t, replacesNotFound, foreignDetail)

		for _, o := range accountOrders(t, service, account.ID) {
			t.Fatalf("a refused newOrder stored order %d", o.ID)
		}
	})

	t.Run("an unknown issuer answers as an unknown serial", func(t *testing.T) {
		service := replacesService(t)
		key := generateTestKey(t)
		account := createTestAccount(t, service, key)
		certID := replacesPredecessor(t, service, account.ID, 0x5454, leafIdentifiers)
		parsed, err := common.ParseCertID(certID)
		require.NoError(t, err)
		parsed.AKI = []byte{1, 2, 3, 4}

		resp := postReplacesOrder(t, service, key, account.ID, parsed.String(), "leaf.example.com")
		respDetail := problemDetail(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
		assert.Equal(t, replacesNotFound, respDetail)
	})

	t.Run("an order sharing no identifier is malformed", func(t *testing.T) {
		service := replacesService(t)
		key := generateTestKey(t)
		account := createTestAccount(t, service, key)
		certID := replacesPredecessor(t, service, account.ID, 0x5555, leafIdentifiers)

		resp := postReplacesOrder(t, service, key, account.ID, certID, "other.example.com")
		respDetail := problemDetail(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
		assert.Contains(t, respDetail, "shares no identifier")
	})

	t.Run("a malformed certificate identifier is malformed", func(t *testing.T) {
		service := replacesService(t)
		key := generateTestKey(t)
		account := createTestAccount(t, service, key)

		for _, value := range []string{"not-a-cert-id", "a.", ".b", "!!.!!"} {
			resp := postReplacesOrder(t, service, key, account.ID, value, "leaf.example.com")
			respDetail := problemDetail(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
			assert.Equal(t, "Invalid replaces certificate identifier", respDetail, value)
		}
	})

	t.Run("a certificate a valid or processing order replaces is alreadyReplaced", func(t *testing.T) {
		for _, status := range []string{common.StatusValid, common.StatusProcessing} {
			service := replacesService(t)
			key := generateTestKey(t)
			account := createTestAccount(t, service, key)
			certID := replacesPredecessor(t, service, account.ID, 0x5656, leafIdentifiers)

			replacing := createTestOrderSimple(t, service, account.ID)
			replacing.Status = status
			replacing.Replaces = certID
			orderDAO, err := service.storageFactory.OrderDAO(account.ID)
			require.NoError(t, err)
			require.NoError(t, orderDAO.Save(context.Background(), replacing))

			resp := postReplacesOrder(t, service, key, account.ID, certID, "leaf.example.com")
			assertErrorType(t, resp, common.ErrTypeAlreadyReplaced, http.StatusConflict)
		}
	})

	t.Run("a pending or invalid replacing order does not replace", func(t *testing.T) {
		for _, status := range []string{common.StatusPending, common.StatusReady, common.StatusInvalid} {
			service := replacesService(t)
			key := generateTestKey(t)
			account := createTestAccount(t, service, key)
			certID := replacesPredecessor(t, service, account.ID, 0x5757, leafIdentifiers)

			replacing := createTestOrderSimple(t, service, account.ID)
			replacing.Status = status
			replacing.Replaces = certID
			orderDAO, err := service.storageFactory.OrderDAO(account.ID)
			require.NoError(t, err)
			require.NoError(t, orderDAO.Save(context.Background(), replacing))

			resp := postReplacesOrder(t, service, key, account.ID, certID, "leaf.example.com")
			require.Equal(t, http.StatusCreated, resp.Code, "%s: %s", status, resp.Body.String())
		}
	})
}

func TestNewOrder_WithoutReplaces(t *testing.T) {
	service := replacesService(t)
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	resp := postReplacesOrder(t, service, key, account.ID, "", "leaf.example.com")
	require.Equal(t, http.StatusCreated, resp.Code, resp.Body.String())
	var body map[string]any
	require.NoError(t, json.NewDecoder(resp.Body).Decode(&body))
	assert.NotContains(t, body, "replaces")

	orders := accountOrders(t, service, account.ID)
	require.Len(t, orders, 1)
	assert.Empty(t, orders[0].Replaces)
}

// readyReplacingOrder stores a "ready" order of accountID for example.com
// that replaces certID.
func readyReplacingOrder(t *testing.T, service *RestService, accountID uint64, certID string) *entities.ACMEOrder {
	t.Helper()
	order := createTestOrderSimple(t, service, accountID)
	order.Status = common.StatusReady
	order.Replaces = certID
	orderDAO, err := service.storageFactory.OrderDAO(accountID)
	require.NoError(t, err)
	require.NoError(t, orderDAO.Save(context.Background(), order))
	return order
}

// finalizeOrder sends a finalize for order with a CSR for example.com.
func finalizeOrder(t *testing.T, service *RestService, key *TestKey, accountID uint64, order *entities.ACMEOrder) *httptest.ResponseRecorder {
	t.Helper()
	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	csrDER, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject:  pkix.Name{CommonName: "example.com"},
		DNSNames: []string{"example.com"},
	}, csrKey)
	require.NoError(t, err)

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, OrderFinalizeRequest{CSR: base64.RawURLEncoding.EncodeToString(csrDER)}, true, accountID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})
	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)
	return resp
}

func TestOrderFinalize_MarksPredecessorReplaced(t *testing.T) {
	service, mockCA, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()
	mockCA.returnedSerialNum = big.NewInt(0x6161)
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	exampleIdentifiers := []entities.ACMEIdentifier{{Type: common.AuthzTypeDNS, Value: "example.com"}}
	certID := replacesPredecessor(t, service, account.ID, 0x6060, exampleIdentifiers)

	// Two orders replacing one certificate may both be pending (RFC 9773
	// Section 5 counts only processing and valid ones).
	first := readyReplacingOrder(t, service, account.ID, certID)
	second := readyReplacingOrder(t, service, account.ID, certID)

	resp := finalizeOrder(t, service, key, account.ID, first)
	require.Equal(t, http.StatusOK, resp.Code, resp.Body.String())

	// The finalized replacement marks the predecessor replaced: a newOrder
	// naming it and the second order's finalize are both refused.
	service.challengeMap["dns-01"] = func(resolver *net.Resolver, ca common.CertificateAuthority, authzValue, challengePort, challengeToken, expectedKeyAuth string) error {
		return nil
	}
	assertErrorType(t, postReplacesOrder(t, service, key, account.ID, certID, "example.com"),
		common.ErrTypeAlreadyReplaced, http.StatusConflict)
	assertErrorType(t, finalizeOrder(t, service, key, account.ID, second),
		common.ErrTypeAlreadyReplaced, http.StatusConflict)

	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	stored, err := orderDAO.Get(context.Background(), second.ID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusReady, stored.Status, "a refused finalize leaves the order ready")
}

func TestMoveToProcessing_OneReplacementWins(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	certID := replacesPredecessor(t, service, account.ID, 0x6262, leafIdentifiers)
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)

	const n = 8
	orders := make([]*entities.ACMEOrder, n)
	for i := range orders {
		orders[i] = readyReplacingOrder(t, service, account.ID, certID)
	}

	problems := make([]*entities.Error, n)
	var wg sync.WaitGroup
	for i := range orders {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			problems[i] = service.moveToProcessing(context.Background(), orderDAO, orders[i])
		}(i)
	}
	wg.Wait()

	moved := 0
	for i, problem := range problems {
		if problem == nil {
			moved++
			continue
		}
		assert.Equal(t, "urn:ietf:params:acme:error:"+common.ErrTypeAlreadyReplaced, problem.Type, "order %d", i)
	}
	assert.Equal(t, 1, moved, "exactly one replacing order moves to processing")
}

func TestMoveToProcessing_WithoutReplacesSaves(t *testing.T) {
	service, _, cleanup := setupTestService(t)
	defer cleanup()
	key := generateTestKey(t)
	account := createTestAccount(t, service, key)
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)

	first := readyReplacingOrder(t, service, account.ID, "")
	second := readyReplacingOrder(t, service, account.ID, "")
	require.Nil(t, service.moveToProcessing(context.Background(), orderDAO, first))
	require.Nil(t, service.moveToProcessing(context.Background(), orderDAO, second))

	stored, err := orderDAO.Get(context.Background(), second.ID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusProcessing, stored.Status)
}

func TestSharesIdentifier(t *testing.T) {
	dns := func(v string) entities.ACMEIdentifier {
		return entities.ACMEIdentifier{Type: common.AuthzTypeDNS, Value: v}
	}
	ip := func(v string) entities.ACMEIdentifier {
		return entities.ACMEIdentifier{Type: common.AuthzTypeIP, Value: v}
	}

	assert.True(t, sharesIdentifier([]entities.ACMEIdentifier{dns("a.example")}, []entities.ACMEIdentifier{dns("b.example"), dns("A.Example")}))
	assert.False(t, sharesIdentifier([]entities.ACMEIdentifier{dns("a.example")}, []entities.ACMEIdentifier{dns("b.example")}))
	assert.False(t, sharesIdentifier([]entities.ACMEIdentifier{dns("192.0.2.1")}, []entities.ACMEIdentifier{ip("192.0.2.1")}), "the type must match too")
	assert.True(t, sharesIdentifier([]entities.ACMEIdentifier{ip("192.0.2.1")}, []entities.ACMEIdentifier{ip("192.0.2.1")}))
	assert.False(t, sharesIdentifier(nil, []entities.ACMEIdentifier{dns("a.example")}))
}
