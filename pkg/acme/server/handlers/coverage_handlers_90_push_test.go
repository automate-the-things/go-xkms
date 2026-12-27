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
	"net"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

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

func TestOrderFinalizeHandler_PreIssuanceHookFailure(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	// Register a pre-issuance hook that fails
	preHookRegistry := NewPreIssuanceHookRegistry()
	preHookRegistry.Register(func(ctx *PreIssuanceHookContext) error {
		return caerrors.VerificationFailureError("pre-issuance check failed: compliance violation")
	})

	service.params = &Params{
		PreIssuanceHooks:   preHookRegistry,
		OrderFinalizeHooks: NewOrderFinalizeHookRegistry(),
	}

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)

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

	assertErrorType(t, resp, common.ErrTypeUnauthorized, http.StatusUnauthorized)
}

func TestOrderFinalizeHandler_IPIdentifierWithTCGCSRFallback(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create order with IP type identifier to trigger TCG-CSR path
	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	order.Identifiers = []entities.ACMEIdentifier{
		{Type: common.AuthzTypeIP, Value: "192.168.1.100"},
	}

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)
	authorizeOrder(t, service, account, order, order.Identifiers[0], "enroll-01")

	// Provide invalid CSR data to trigger TCG-CSR parsing attempt
	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString([]byte("not-a-valid-csr-or-tcg-csr")),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	// Should return malformed error since TCG-CSR parsing will also fail
	assertErrorType(t, resp, common.ErrTypeMalformedError, http.StatusBadRequest)
}

func TestOrderFinalizeHandler_EKCertWithMinimalCSRFields(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Generate an EK public key for the permanent identifier
	ekKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ekPubKeyBytes, err := x509.MarshalPKIXPublicKey(&ekKey.PublicKey)
	require.NoError(t, err)
	ekPubKeyB64 := base64.RawURLEncoding.EncodeToString(ekPubKeyBytes)

	// Create order with permanent-identifier for endorse-01
	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	order.Identifiers = []entities.ACMEIdentifier{
		{Type: common.AuthzTypePermanentIdentifier, Value: ekPubKeyB64},
	}

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)
	authorizeOrder(t, service, account, order, order.Identifiers[0], "endorse-01")

	// Create CSR with minimal fields (just common name, no other subject info)
	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "minimal-device",
		},
		// No Organization, OrganizationalUnit, Country, etc.
	}

	csrDER := createEndorse01CSR(t, template, csrKey)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	// Should succeed with EK certificate issuance even with minimal fields
	require.Equal(t, http.StatusOK, resp.Code)

	var orderResp entities.ACMEOrder
	err = json.NewDecoder(resp.Body).Decode(&orderResp)
	require.NoError(t, err)
	assert.Equal(t, common.StatusValid, orderResp.Status)
}

// TestOrderFinalizeHandler_DeviceAttest01Path is the full-handler success
// case for go-xkms#684: a device-attest-01 CSR whose RFC 4043
// permanentIdentifier otherName matches the order's authorized identifier,
// and which carries no other SAN the order did not authorize, is issued.
func TestOrderFinalizeHandler_DeviceAttest01Path(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	// Create order with permanent-identifier but NOT a base64-encoded public key
	// This should be treated as device-attest-01 (not endorse-01)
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

	// go-xkms#789: finalization refuses a permanent-identifier order with no
	// validated device-attest-01 attestation to bind the CSR's key against,
	// so this fixture attaches one for the same key the CSR below uses.
	attachDeviceAttestation(t, service, order, account.ID, deviceAttestTestIdentity, csrKey)
	require.NoError(t, orderDAO.Save(ctx, order))

	// The DICE device's possession request (go-xkms#1441), which carries the
	// RFC 4043 permanentIdentifier otherName the order authorizes.
	csr := devicePossessionCSR(t, csrKey, deviceAttestTestIdentity, deviceAttestTestKeyAuth)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csr.Raw),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	// Should succeed with standard certificate (device-attest-01 path)
	require.Equal(t, http.StatusOK, resp.Code)

	var orderResp entities.ACMEOrder
	err = json.NewDecoder(resp.Body).Decode(&orderResp)
	require.NoError(t, err)
	assert.Equal(t, common.StatusValid, orderResp.Status)
}

// TestOrderFinalizeHandler_DeviceAttest01Path_RejectsUnauthorizedSAN is the
// go-xkms#684 regression at the full HTTP handler level: before the fix, a
// device-attest-01 CSR whose CommonName matched the order's permanent
// identifier was issued a certificate regardless of what DNS names its SANs
// carried, because the identifier was read from the CommonName and the SANs
// were never checked. This CSR's "device.local" DNS SAN is not one of the
// order's authorized identifiers and must be refused.
func TestOrderFinalizeHandler_DeviceAttest01Path_RejectsUnauthorizedSAN(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	order.Identifiers = []entities.ACMEIdentifier{
		{Type: common.AuthzTypePermanentIdentifier, Value: "device-serial-123456"},
	}

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)
	authorizeOrder(t, service, account, order, order.Identifiers[0], common.ChallengeTypeDeviceAttest01)

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "device-serial-123456",
		},
		DNSNames: []string{"device.local"},
	}
	csr := createPermanentIdentifierCSR(t, template, csrKey, "device-serial-123456")

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csr.Raw),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	assertErrorType(t, resp, common.ErrTypeRejectedIdentifier, http.StatusForbidden)

	updated, err := orderDAO.Get(ctx, order.ID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusReady, updated.Status,
		"a CSR rejected before validation must leave the order retryable, not stranded")
}

// TestOrderFinalizeHandler_DeviceAttest01Path_RejectsCommonNameFallback is
// the CommonName-only regression: a CSR carrying no permanentIdentifier
// otherName at all - only a CommonName equal to the order's authorized
// value - must be refused rather than silently accepted via a CommonName
// fallback.
func TestOrderFinalizeHandler_DeviceAttest01Path_RejectsCommonNameFallback(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	order.Identifiers = []entities.ACMEIdentifier{
		{Type: common.AuthzTypePermanentIdentifier, Value: "device-serial-123456"},
	}

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)
	authorizeOrder(t, service, account, order, order.Identifiers[0], common.ChallengeTypeDeviceAttest01)

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "device-serial-123456",
		},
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

	assertErrorType(t, resp, common.ErrTypeBadCSR, http.StatusBadRequest)

	updated, err := orderDAO.Get(ctx, order.ID)
	require.NoError(t, err)
	assert.Equal(t, common.StatusReady, updated.Status)
}

// Test EK certificate with IP addresses in CSR
func TestOrderFinalizeHandler_EKCertWithIPAddresses(t *testing.T) {
	service, _, cleanup := setupTestServiceWithMockCA(t)
	defer cleanup()

	key := generateTestKey(t)
	account := createTestAccount(t, service, key)

	ekKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	ekPubKeyBytes, err := x509.MarshalPKIXPublicKey(&ekKey.PublicKey)
	require.NoError(t, err)
	ekPubKeyB64 := base64.RawURLEncoding.EncodeToString(ekPubKeyBytes)

	// The order authorizes both the permanent identifier (the EK public key
	// being certified) and the two IP SANs the CSR below requests: since
	// matchesEndorse01Identifier requires exact correspondence for DNS/IP
	// SANs, an unauthorized IP would otherwise be rejected before the EK
	// certificate issuance path this test exercises is ever reached.
	order := createTestOrderSimple(t, service, account.ID)
	order.Status = common.StatusReady
	order.Identifiers = []entities.ACMEIdentifier{
		{Type: common.AuthzTypePermanentIdentifier, Value: ekPubKeyB64},
		{Type: common.AuthzTypeIP, Value: "192.168.1.100"},
		{Type: common.AuthzTypeIP, Value: "10.0.0.1"},
	}

	ctx := context.Background()
	orderDAO, err := service.storageFactory.OrderDAO(account.ID)
	require.NoError(t, err)
	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)
	authorizeOrder(t, service, account, order, order.Identifiers[0], "endorse-01")

	csrKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	template := &x509.CertificateRequest{
		Subject: pkix.Name{
			CommonName: "device-with-ip",
		},
		IPAddresses: []net.IP{net.ParseIP("192.168.1.100"), net.ParseIP("10.0.0.1")},
	}

	csrDER := createEndorse01CSR(t, template, csrKey)

	payload := OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(csrDER),
	}

	url := fmt.Sprintf("%s/acme/orders/%d/finalize", service.baseRESTURI, order.ID)
	req := createJWSRequest(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	require.Equal(t, http.StatusOK, resp.Code)
}
