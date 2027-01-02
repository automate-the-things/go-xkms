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
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockCAAValidator92Push is a mock CAA validator for testing CAA validation paths.
type mockCAAValidator92Push struct {
	shouldFail    bool
	failWithCAA   bool
	failDomain    string
	validateCount int
}

func (m *mockCAAValidator92Push) Validate(_ context.Context, domain string, _ bool, _ string, _ string) error {
	m.validateCount++
	if m.shouldFail {
		if m.failDomain != "" && domain != m.failDomain {
			return nil
		}
		if m.failWithCAA {
			return &server.ErrCAAValidationFailed{
				Domain: domain,
				Reason: "CAA record prohibits issuance",
			}
		}
		return caerrors.InternalServerError("DNS resolution error for %s", domain)
	}
	return nil
}

// createCAAValidatedAuthz saves a valid, single-challenge authorization
// matching order's first (DNS) identifier at the authorization URL
// createTestOrderSimple already put in order.Authorizations. The
// mockCAAValidator92Push-backed tests below drive the CAA outcome entirely
// through the mock, not through this authorization's own state, but the
// finalize handler now resolves an RFC 8657 validated method from a real
// authorization before it ever calls the CAA validator, so one must exist.
func createCAAValidatedAuthz(t *testing.T, service *RestService, account *entities.ACMEAccount, order *entities.ACMEOrder) {
	t.Helper()
	require.NotEmpty(t, order.Authorizations)

	authzDAO, err := service.storageFactory.AuthorizationDAO(account.ID)
	require.NoError(t, err)

	authzID, err := ParseAccountID(order.Authorizations[0])
	require.NoError(t, err)

	identifier := order.Identifiers[0]
	wildcard := strings.HasPrefix(identifier.Value, "*.")
	domain := strings.TrimPrefix(identifier.Value, "*.")

	authz := &entities.ACMEAuthorization{
		ID:         authzID,
		Identifier: entities.ACMEIdentifier{Type: common.AuthzTypeDNS, Value: domain},
		Status:     common.StatusValid,
		Expires:    time.Now().Add(24 * time.Hour).Format(time.RFC3339),
		Wildcard:   wildcard,
		AccountID:  account.ID,
		OrderID:    order.ID,
		Challenges: []entities.ACMEChallenge{
			{ID: 1, Type: common.ChallengeTypeHTTP01, Status: common.StatusValid, AccountID: account.ID},
		},
	}
	require.NoError(t, authzDAO.Save(context.Background(), authz))
}

// TestCov92_OrderFinalizeHandler_CAAValidationSuccess tests the CAA validation
// success path within the OrderFinalizeHandler.
func TestCov92_OrderFinalizeHandler_CAAValidationSuccess(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	caaValidator := &mockCAAValidator92Push{}
	service.caaValidator = caaValidator

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)
	createCAAValidatedAuthz(t, service, account, order)

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "example.com",
		},
		DNSNames: []string{"example.com"},
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, csrKey)
	require.NoError(t, err)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, 1, caaValidator.validateCount, "CAA validator should have been called once for the DNS identifier")
}

// TestCov92_OrderFinalizeHandler_CAAValidationFailure tests the CAA validation
// failure path when the CAA record prohibits issuance.
func TestCov92_OrderFinalizeHandler_CAAValidationFailure(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	caaValidator := &mockCAAValidator92Push{
		shouldFail:  true,
		failWithCAA: true,
	}
	service.caaValidator = caaValidator

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)
	createCAAValidatedAuthz(t, service, account, order)

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "example.com",
		},
		DNSNames: []string{"example.com"},
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, csrKey)
	require.NoError(t, err)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeCAAError, http.StatusUnauthorized)
}

// TestCov92_OrderFinalizeHandler_CAAValidationDNSError tests the CAA validation
// path when DNS resolution fails (non-CAA error).
func TestCov92_OrderFinalizeHandler_CAAValidationDNSError(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	caaValidator := &mockCAAValidator92Push{
		shouldFail:  true,
		failWithCAA: false,
	}
	service.caaValidator = caaValidator

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)
	createCAAValidatedAuthz(t, service, account, order)

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "example.com",
		},
		DNSNames: []string{"example.com"},
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, csrKey)
	require.NoError(t, err)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeCAAError, http.StatusUnauthorized)
}

// TestCov92_OrderFinalizeHandler_CAAValidationSkipsNonDNS tests that CAA validation
// skips non-DNS identifiers (permanent-identifier type).
func TestCov92_OrderFinalizeHandler_CAAValidationSkipsNonDNS(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	caaValidator := &mockCAAValidator92Push{
		shouldFail:  true,
		failWithCAA: true,
	}
	service.caaValidator = caaValidator

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	order.Identifiers = []entities.ACMEIdentifier{
		{Type: common.AuthzTypePermanentIdentifier, Value: deviceAttestTestIdentity},
	}

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	// The order's key-binding gate (go-xkms#789) requires a validated
	// device-attest-01 attestation for a permanent-identifier order before it
	// will sign anything; this test is about CAA being skipped, not about
	// that gate, so a matching one is attached.
	attachDeviceAttestation(t, service, order, account.ID, deviceAttestTestIdentity, csrKey)
	require.NoError(t, orderDAO.Save(ctx, order))

	csr := devicePossessionCSR(t, csrKey, deviceAttestTestIdentity, deviceAttestTestKeyAuth)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csr.Raw),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	require.Equal(t, http.StatusOK, resp.Code)
	assert.Equal(t, 0, caaValidator.validateCount, "CAA validator should not be called for non-DNS identifiers")
}

// TestCov92_OrderFinalizeHandler_CAAValidationWildcard tests CAA validation
// with a wildcard DNS identifier that strips the *. prefix.
func TestCov92_OrderFinalizeHandler_CAAValidationWildcard(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	caaValidator := &mockCAAValidator92Push{
		shouldFail:  true,
		failWithCAA: true,
		failDomain:  "example.com",
	}
	service.caaValidator = caaValidator

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	order.Identifiers = []entities.ACMEIdentifier{
		{Type: common.AuthzTypeDNS, Value: "*.example.com"},
	}

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)
	createCAAValidatedAuthz(t, service, account, order)

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "*.example.com",
		},
		DNSNames: []string{"*.example.com"},
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, csrKey)
	require.NoError(t, err)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeCAAError, http.StatusUnauthorized)
	assert.Equal(t, 1, caaValidator.validateCount)
}

func TestOrderFinalizeHandler_WildcardCAA(t *testing.T) {
	service, mockCA, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	mockCA.returnedSerialNum = nil // Will use default

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create order with wildcard DNS identifier
	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	order.Identifiers = []entities.ACMEIdentifier{
		{Type: common.AuthzTypeDNS, Value: "*.example.com"},
	}

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)

	// Generate CSR matching wildcard
	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "*.example.com",
		},
		DNSNames: []string{"*.example.com"},
	}

	csrDER, err := x509.CreateCertificateRequest(rand.Reader, template, csrKey)
	require.NoError(t, err)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	// Should succeed since there's no CAA validator configured
	require.Equal(t, http.StatusOK, resp.Code)
}
