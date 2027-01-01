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

//go:build integration && tpm2

package tpm_test

import (
	"bytes"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/gorilla/mux"
	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
	enroll01 "github.com/jeremyhahn/go-xkms/pkg/acme/challenges/enroll-01"
	"github.com/jeremyhahn/go-xkms/pkg/acme/common"
	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
	"github.com/jeremyhahn/go-xkms/pkg/acme/server/handlers"
	acmeobjstore "github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmssdk "github.com/jeremyhahn/go-xkms/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestFinalizeTCGCSR_Success tests successful TCG-CSR-IDEVID finalization
// with real TPM attestation data from swtpm
func TestFinalizeTCGCSR_Success(t *testing.T) {
	// Check if swtpm is available
	RequireSwtpm(t)

	// Setup test service with real CA
	service, cleanup := setupTestServiceWithRealCA(t)
	defer cleanup()

	// Create ACME account
	key := generateTestKeyPair(t)
	account := createTestAccountForService(t, service, key)

	// Create device identifier
	deviceID := fmt.Sprintf("test-device-%d", time.Now().Unix())

	// Connect to swtpm and generate real TCG-CSR-IDEVID
	swtpm := NewSwtpmConnection(t, deviceID)
	defer swtpm.Close()

	err := swtpm.InitializeTPM()
	require.NoError(t, err, "Failed to initialize TPM")

	err = swtpm.Provision()
	require.NoError(t, err, "Failed to provision TPM")

	// Create IDevID and TCG-CSR-IDEVID
	qualifyingData := []byte("test-qualifying-data")
	err = swtpm.CreateIDevID(qualifyingData)
	require.NoError(t, err, "Failed to create IDevID")

	// Create the order enroll-01 validated for this TPM
	order := createTestOrderWithPermanentID(t, service, account.ID, deviceID, swtpm.EnrollActivation())

	packedCSR := swtpm.GetPackedCSR()
	require.NotEmpty(t, packedCSR, "Packed CSR should not be empty")

	t.Logf("Generated TCG-CSR-IDEVID: %d bytes", len(packedCSR))

	// Create finalize request with TCG-CSR
	payload := handlers.OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(packedCSR),
	}

	// Create HTTP request
	url := fmt.Sprintf("https://acme.test.example.com/acme/order/%d/finalize", order.ID)
	req := createJWSRequestForService(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})
	req.RemoteAddr = deviceID

	// Execute request
	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	// Verify response
	require.Equal(t, http.StatusOK, resp.Code, "Expected successful finalization, got response: %s", resp.Body.String())

	var orderResp entities.ACMEOrder
	err = json.NewDecoder(resp.Body).Decode(&orderResp)
	require.NoError(t, err, "Failed to decode order response")

	assert.Equal(t, common.StatusValid, orderResp.Status, "Order should be valid after finalization")
	assert.NotEmpty(t, orderResp.Certificate, "Certificate URL should be set")
	assert.Contains(t, orderResp.Certificate, "/acme/cert/", "Certificate URL should have correct format")

	// Verify certificate was saved
	certDAO, err := service.GetStorageFactory().CertificateDAO()
	require.NoError(t, err)

	// Extract serial number from certificate URL
	// URL format: https://acme.test.example.com/acme/cert/8318666562681616638
	serialNum := extractSerialFromURL(t, orderResp.Certificate)

	cert, err := certDAO.Get(context.Background(), serialNum)
	require.NoError(t, err, "Certificate should be saved")
	assert.NotEmpty(t, cert.PEM, "Certificate PEM should not be empty")

	// Parse and verify the certificate chain (IAK + IDevID)
	parsedCerts := parseCertificateChain(t, []byte(cert.PEM))
	require.GreaterOrEqual(t, len(parsedCerts), 2, "Should have at least IAK and IDevID certificates")

	iakCert := parsedCerts[0]
	idevidCert := parsedCerts[1]

	// The IAK and IDevID certificates are issued for the same device but are
	// NOT the same Common Name: pkg/ca prefixes the IAK's with "iak-" so two
	// certificates under the same issuing hierarchy never share a Subject
	// (confirmed against the actual issued certificates, not assumed).
	expectedCN := fmt.Sprintf("TEST-MODEL-%s", deviceID)
	assert.Equal(t, "iak-"+expectedCN, iakCert.Subject.CommonName, "IAK cert should have device identifier CN")
	assert.Equal(t, expectedCN, idevidCert.Subject.CommonName, "IDevID cert should have device identifier CN")

	t.Logf("IAK Certificate: CN=%s", iakCert.Subject.CommonName)
	t.Logf("IDevID Certificate: CN=%s", idevidCert.Subject.CommonName)

	// Verify IAK has the AIK Certificate marker extension (tcg-kp-AIKCertificate,
	// OID 2.23.133.8.3). This purpose lives inside the standard extKeyUsage
	// extension's SEQUENCE OF OIDs (as UnknownExtKeyUsage, since Go's x509
	// package has no named constant for it) -- it is not a standalone
	// extension of its own, so iakCert.Extensions never contains an entry
	// whose Id equals it. attestation_integration_test.go's "IAK Certificate
	// Has TCG AIK Marker" subtest checks the right field; this mirrors it.
	hasAIKMarker := false
	for _, oid := range iakCert.UnknownExtKeyUsage {
		if oid.Equal(ca.OIDTCGKpAIKCertificate) {
			hasAIKMarker = true
			break
		}
	}
	assert.True(t, hasAIKMarker, "IAK certificate should have AIK marker extension")

	LogCertificate(t, iakCert, "Generated IAK Certificate")
	LogCertificate(t, idevidCert, "Generated IDevID Certificate")
}

// TestFinalizeTCGCSR_InvalidCSRData tests TCG-CSR with invalid data
func TestFinalizeTCGCSR_InvalidCSRData(t *testing.T) {
	service, cleanup := setupTestServiceWithRealCA(t)
	defer cleanup()

	key := generateTestKeyPair(t)
	account := createTestAccountForService(t, service, key)

	deviceID := "test-invalid-csr"
	_, ekCert := swtpmTestEKIssuer()
	order := createTestOrderWithPermanentID(t, service, account.ID, deviceID, &enroll01.Activation{
		EKCertificate: ekCert,
		AttestPub:     []byte("activated-iak-public-area"),
	})

	// Create payload with invalid CSR data
	payload := handlers.OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString([]byte("invalid-tcg-csr-data")),
	}

	url := fmt.Sprintf("https://acme.test.example.com/acme/order/%d/finalize", order.ID)
	req := createJWSRequestForService(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})
	req.RemoteAddr = deviceID

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	// Should return malformed error
	assert.Equal(t, http.StatusBadRequest, resp.Code)

	var acmeError entities.Error
	err := json.NewDecoder(resp.Body).Decode(&acmeError)
	require.NoError(t, err)
	assert.Contains(t, acmeError.Type, common.ErrTypeMalformedError)
}

// TestFinalizeTCGCSR_VerificationFailure tests TCG-CSR with verification failures
// TestFinalizeTCGCSR_VerificationFailure changes only the signature of a CSR
// the service would otherwise accept, so that the signature check, and no
// earlier one, has to refuse it.
func TestFinalizeTCGCSR_VerificationFailure(t *testing.T) {
	RequireSwtpm(t)

	var serviceLog bytes.Buffer
	service, cleanup := setupTestServiceWithLog(t, &serviceLog)
	defer cleanup()

	key := generateTestKeyPair(t)
	account := createTestAccountForService(t, service, key)

	deviceID := fmt.Sprintf("test-verify-fail-%d", time.Now().Unix())

	swtpm := NewSwtpmConnection(t, deviceID)
	defer swtpm.Close()

	err := swtpm.InitializeTPM()
	require.NoError(t, err)

	err = swtpm.Provision()
	require.NoError(t, err)

	err = swtpm.CreateIDevID([]byte("original-qualifying-data"))
	require.NoError(t, err)

	order := createTestOrderWithPermanentID(t, service, account.ID, deviceID, swtpm.EnrollActivation())
	packedCSR := swtpm.GetPackedCSR()
	require.NotEmpty(t, packedCSR)

	// Flip one bit of the signature and leave every other field as it is.
	tampered, err := tpm2.UnmarshalIDevIDCSR(packedCSR)
	require.NoError(t, err)
	require.NotEmpty(t, tampered.Signature)
	tampered.Signature[len(tampered.Signature)-1] ^= 0x01
	tamperedCSR, err := tpm2.PackIDevIDCSR(tampered)
	require.NoError(t, err)

	// The changed CSR still unpacks, and differs in its signature only.
	original, err := tpm2.UnmarshalIDevIDCSR(packedCSR)
	require.NoError(t, err)
	reread, err := tpm2.UnmarshalIDevIDCSR(tamperedCSR)
	require.NoError(t, err)
	_, err = tpm2.UnpackIDevIDCSR(reread)
	require.NoError(t, err, "the changed CSR must still unpack")
	require.Equal(t, original.CsrContents, reread.CsrContents)
	require.NotEqual(t, original.Signature, reread.Signature)

	finalize := func(csr []byte) *httptest.ResponseRecorder {
		payload := handlers.OrderFinalizeRequest{
			CSR: base64.RawURLEncoding.EncodeToString(csr),
		}
		url := fmt.Sprintf("https://acme.test.example.com/acme/order/%d/finalize", order.ID)
		req := createJWSRequestForService(t, service, key, url, payload, true, account.ID)
		req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})
		req.RemoteAddr = deviceID

		resp := httptest.NewRecorder()
		service.OrderFinalizeHandler(resp, req)
		return resp
	}

	resp := finalize(tamperedCSR)
	require.Equal(t, http.StatusInternalServerError, resp.Code, resp.Body.String())
	var problem entities.Error
	require.NoError(t, json.Unmarshal(resp.Body.Bytes(), &problem))
	assert.Equal(t, common.ServerInternal("").Type, problem.Type)
	assert.Equal(t, "Failed to sign TCG-CSR-IDEVID", problem.Detail)

	// The response gives one detail for every reason the CA refuses a CSR;
	// the service log names the signature.
	assert.Contains(t, serviceLog.String(),
		ca.ErrTCGCSRVerificationFailed.Error()+": "+tpm2.ErrInvalidSignature.Error())

	// The same order accepts the CSR with its own signature.
	resp = finalize(packedCSR)
	assert.Equal(t, http.StatusOK, resp.Code, resp.Body.String())
}

// TestFinalizeTCGCSR_WrongIdentifierType tests order without permanent-identifier
func TestFinalizeTCGCSR_WrongIdentifierType(t *testing.T) {
	service, cleanup := setupTestServiceWithRealCA(t)
	defer cleanup()

	key := generateTestKeyPair(t)
	account := createTestAccountForService(t, service, key)

	// Create order with DNS identifier instead of permanent-identifier
	ctx := context.Background()
	orderDAO, err := service.GetStorageFactory().OrderDAO(account.ID)
	require.NoError(t, err)

	// Generate order ID
	orderID, err := handlers.GenerateID()
	require.NoError(t, err, "Failed to generate order ID")

	order := &entities.ACMEOrder{
		ID:     orderID,
		Status: common.StatusReady,
		Identifiers: []entities.ACMEIdentifier{
			{Type: common.AuthzTypeDNS, Value: "example.com"},
		},
		AccountID: account.ID,
	}

	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)

	// Try to finalize with TCG-CSR (invalid for DNS identifier)
	payload := handlers.OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString([]byte("fake-tcg-csr")),
	}

	url := fmt.Sprintf("https://acme.test.example.com/acme/order/%d/finalize", order.ID)
	req := createJWSRequestForService(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	// Should fail because DNS identifiers can't use TCG-CSR
	assert.Equal(t, http.StatusBadRequest, resp.Code)
}

// TestFinalizeTCGCSR_WithOrderFinalizeHooks tests hook execution with TCG-CSR
func TestFinalizeTCGCSR_WithOrderFinalizeHooks(t *testing.T) {
	RequireSwtpm(t)

	service, cleanup := setupTestServiceWithRealCA(t)
	defer cleanup()

	// Track hook execution
	hookExecuted := false
	var hookContext *handlers.OrderFinalizeHookContext

	// Register hook
	registry := handlers.NewOrderFinalizeHookRegistry()
	registry.Register(func(ctx *handlers.OrderFinalizeHookContext) error {
		hookExecuted = true
		hookContext = ctx
		return nil
	})

	service.SetOrderFinalizeHooks(registry)

	// Create account and order
	key := generateTestKeyPair(t)
	account := createTestAccountForService(t, service, key)

	deviceID := fmt.Sprintf("test-hooks-%d", time.Now().Unix())

	// Generate TCG-CSR
	swtpm := NewSwtpmConnection(t, deviceID)
	defer swtpm.Close()

	err := swtpm.InitializeTPM()
	require.NoError(t, err)

	err = swtpm.Provision()
	require.NoError(t, err)

	err = swtpm.CreateIDevID([]byte("hook-test-data"))
	require.NoError(t, err)

	order := createTestOrderWithPermanentID(t, service, account.ID, deviceID, swtpm.EnrollActivation())
	packedCSR := swtpm.GetPackedCSR()

	payload := handlers.OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(packedCSR),
	}

	url := fmt.Sprintf("https://acme.test.example.com/acme/order/%d/finalize", order.ID)
	req := createJWSRequestForService(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})
	req.RemoteAddr = deviceID

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	require.Equal(t, http.StatusOK, resp.Code, "Expected successful finalization, got: %s", resp.Body.String())
	assert.True(t, hookExecuted, "Hook should have been executed")

	// Verify hook context
	require.NotNil(t, hookContext)
	assert.True(t, hookContext.IsTCGCSR, "Hook context should indicate TCG-CSR")
	assert.NotNil(t, hookContext.TCGData, "TCG enrollment data should be present")
	assert.Equal(t, "TEST-MODEL", hookContext.TCGData.ProductModel)
	assert.Equal(t, deviceID, hookContext.TCGData.ProductSerial)
	assert.NotNil(t, hookContext.TCGData.EKCertificate)
	assert.NotNil(t, hookContext.TCGData.IAKCertificateDER)
	assert.NotNil(t, hookContext.TCGData.IDevIDCertificateDER)
}

// TestFinalizeTCGCSR_HookFailure tests hook failure handling
func TestFinalizeTCGCSR_HookFailure(t *testing.T) {
	RequireSwtpm(t)

	service, cleanup := setupTestServiceWithRealCA(t)
	defer cleanup()

	// Register hook that always fails
	registry := handlers.NewOrderFinalizeHookRegistry()
	registry.Register(func(ctx *handlers.OrderFinalizeHookContext) error {
		return caerrors.InternalServerError("hook execution failed")
	})

	service.SetOrderFinalizeHooks(registry)

	key := generateTestKeyPair(t)
	account := createTestAccountForService(t, service, key)

	deviceID := fmt.Sprintf("test-hook-fail-%d", time.Now().Unix())

	swtpm := NewSwtpmConnection(t, deviceID)
	defer swtpm.Close()

	err := swtpm.InitializeTPM()
	require.NoError(t, err)

	err = swtpm.Provision()
	require.NoError(t, err)

	err = swtpm.CreateIDevID([]byte("hook-fail-test"))
	require.NoError(t, err)

	order := createTestOrderWithPermanentID(t, service, account.ID, deviceID, swtpm.EnrollActivation())
	packedCSR := swtpm.GetPackedCSR()

	payload := handlers.OrderFinalizeRequest{
		CSR: base64.RawURLEncoding.EncodeToString(packedCSR),
	}

	url := fmt.Sprintf("https://acme.test.example.com/acme/order/%d/finalize", order.ID)
	req := createJWSRequestForService(t, service, key, url, payload, true, account.ID)
	req = mux.SetURLVars(req, map[string]string{"id": fmt.Sprintf("%d", order.ID)})
	req.RemoteAddr = deviceID

	resp := httptest.NewRecorder()
	service.OrderFinalizeHandler(resp, req)

	// Should fail due to hook error
	assert.Equal(t, http.StatusInternalServerError, resp.Code)

	var acmeError entities.Error
	err = json.NewDecoder(resp.Body).Decode(&acmeError)
	require.NoError(t, err)
	assert.Contains(t, strings.ToLower(acmeError.Detail), "hook failed")
}

// =============================================================================
// Test infrastructure helpers
// =============================================================================

// newTestCA creates an initialized TCGCA backed by in-memory software storage.
// Returns the CA and a cleanup function that resets the xkms service singleton.
// The CA is a root+intermediate hierarchy; the intermediate is returned as the
// issuing CA because it is the one that signs device certificates.
func newTestCA(t *testing.T) (ca.TCGCA, func()) {
	t.Helper()

	// Reset any lingering singleton state from a previous test.
	xkmssdk.ServiceReset()

	// Build in-memory key storage and certificate storage.
	keyStorageBackend, err := xkmssdk.NewMemoryBackend()
	require.NoError(t, err)

	certStorageBackend, err := xkmssdk.NewMemoryBackend()
	require.NoError(t, err)

	// PKCS#8 provider wraps key storage. AllowPlaintextKeys is the documented
	// test-fixture escape hatch (pkg/keyprovider/pkcs8/errors.go:
	// ErrPlaintextKeyNotAllowed) for exactly this shape: an in-memory CA root
	// key with no per-key password, matching the same fixture idiom used by
	// pkg/keyprovider/pkcs8/pkcs8_test.go, test/integration/pkcs8, and
	// test/integration/tpm2/capture_helper.go. Production CA key material
	// still goes through the unmodified pkcs8 validation — this only opts in
	// the throwaway keys this in-process test CA generates and discards.
	pkcs8Backend, err := xkmssdk.NewPKCS8Backend(&xkmssdk.PKCS8BackendConfig{
		KeyStorage:         keyStorageBackend,
		AllowPlaintextKeys: true,
	})
	require.NoError(t, err)

	// xkms Backend bundles the key provider and certificate storage.
	keyStore, err := xkmssdk.NewServiceBackend(&xkmssdk.ServiceBackendConfig{
		Backend:     pkcs8Backend,
		CertStorage: certStorageBackend,
	})
	require.NoError(t, err)

	// Register the backend with the xkms service singleton.
	err = xkmssdk.ServiceInitialize(&xkmssdk.ServiceConfig{
		Backends: map[string]xkmssdk.ServiceBackend{
			"software": keyStore,
		},
		DefaultBackend: "software",
	})
	require.NoError(t, err)

	// Build an in-memory CertStore for the CA.
	certStore, err := xkmssdk.NewCertStore(&xkmssdk.CertStoreConfig{
		DAOs: testutil.NewMemoryDAOFactory(),
	})
	require.NoError(t, err)

	// Key configuration shared across root and intermediate: ECDSA P-256.
	ecdsaKey := &types.KeyConfig{
		KeyAlgorithm:       types.AlgorithmECDSA,
		Hash:               types.HashSHA256,
		SignatureAlgorithm: types.SigECDSAWithSHA256,
		StoreType:          types.StoreSoftware,
		ECCConfig:          &types.ECCConfig{Curve: types.CurveP256},
		KeyType:            "CA",
	}

	params := &ca.Params{
		Identity: []ca.Identity{
			{
				Subject: ca.Subject{
					CommonName:   "Test Root CA",
					Organization: "Test Organization",
					Country:      "US",
				},
				Valid:         ca.DefaultRootValidityYears,
				Keys:          []*types.KeyConfig{ecdsaKey},
				IsRoot:        true,
				MaxPathLength: 1,
			},
			{
				Subject: ca.Subject{
					CommonName:   "Test Intermediate CA",
					Organization: "Test Organization",
					Country:      "US",
				},
				Valid:    ca.DefaultIntermediateValidityYears,
				Keys:     []*types.KeyConfig{ecdsaKey},
				ParentCA: "Test Root CA",
			},
		},
		Config: &ca.CAConfig{
			DefaultCertValidityDays: ca.DefaultCertValidityDays,
			// The device-attestation tests present an EK certificate signed
			// by swtpmTestEKIssuer (see swtpm_helper_test.go's
			// generateEKCertificate); without a configured trust anchor,
			// pkg/ca/tcg_ek_trust.go's ekRootPool refuses every EK
			// certificate with ErrTCGEKCertUntrusted ("no ek trust anchors
			// configured") — there is deliberately no "skip the check" path.
			TCGConfig: &ca.TCGConfig{
				TrustAnchors: &truststore.Config{
					ExternalRootPaths: []string{writeSwtpmTestEKRootPEM(t)},
				},
			},
		},
		KeyStore:  keyStore,
		CertStore: certStore,
		// One software backend serves every CA and StoreType in this test.
		BackendForStore: func(string, types.StoreType) (xkms.Backend, error) {
			return keyStore, nil
		},
		RevocationStore:  xkmsstorage.NewMemory(),
		UnloggedIssuance: true,
		// pkg/ca/attestation.go's local-attestation import (exercised by
		// TestCAImportLocalAttestation*) persists evidence through the
		// object store and refuses with ErrObjectStoreRequired when none is
		// configured; qrdbstorage.NewMemoryStorage() is the same in-memory implementation
		// pkg/ca's own tests use (e.g. coverage_boost10_test.go).
		ObjectStore: qrdbstorage.NewMemoryStorage(),
	}

	ctx := context.Background()
	_, intermediate, err := ca.NewCA(ctx, params)
	require.NoError(t, err)

	tcgCA, ok := intermediate.(ca.TCGCA)
	require.True(t, ok, "intermediate CA must implement ca.TCGCA")

	cleanup := func() {
		_ = xkmssdk.ServiceClose()
	}

	return tcgCA, cleanup
}

// setupTestServiceWithRealCA creates a test ACME service with a real CA for TPM tests.
func setupTestServiceWithRealCA(t *testing.T) (*handlers.RestService, func()) {
	t.Helper()
	return setupTestServiceWithLog(t, os.Stdout)
}

// setupTestServiceWithLog is setupTestServiceWithRealCA with the service's
// error log written to logOut.
func setupTestServiceWithLog(t *testing.T, logOut io.Writer) (*handlers.RestService, func()) {
	t.Helper()

	// Build an in-memory KV store for ACME entity storage.
	kv, err := kvadapter.New(xkmsstorage.NewMemory())
	require.NoError(t, err)

	storageFactory, err := acmeobjstore.NewFactoryFromKVStore(kv)
	require.NoError(t, err)

	realCA, caCleanup := newTestCA(t)

	logger := slog.New(slog.NewTextHandler(logOut, &slog.HandlerOptions{
		Level: slog.LevelError,
	}))

	params := &handlers.Params{
		BaseRESTURI:    "https://acme.test.example.com",
		CA:             realCA,
		CAAIdentities:  []string{"acme.test.example.com"},
		ChallengeMap:   make(map[string]common.ChallengeVerifierFunc),
		Logger:         logger,
		StorageFactory: storageFactory,
		TermsOfService: "https://acme.test.example.com/tos",
	}

	service, err := handlers.NewRestService(params)
	require.NoError(t, err)

	return service.(*handlers.RestService), caCleanup
}

// generateTestKeyPair creates a test ECDSA key pair.
func generateTestKeyPair(t *testing.T) *TestKeyPair {
	t.Helper()
	privateKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	return &TestKeyPair{
		PrivateKey: privateKey,
		PublicKey:  privateKey.Public(),
	}
}

// TestKeyPair holds a test keypair.
type TestKeyPair struct {
	PrivateKey crypto.Signer
	PublicKey  crypto.PublicKey
}

// createTestAccountForService creates a test ACME account in the service's storage.
func createTestAccountForService(t *testing.T, service *handlers.RestService, key *TestKeyPair) *entities.ACMEAccount {
	t.Helper()

	ctx := context.Background()

	accountDAO, err := service.GetStorageFactory().AccountDAO()
	require.NoError(t, err)

	pubKeyPEM, err := xkmssdk.EncodePublicKeyPEM(key.PublicKey)
	require.NoError(t, err)

	accountID, err := handlers.AccountIDFromPublicKey(key.PublicKey)
	require.NoError(t, err)

	account := &entities.ACMEAccount{
		ID:                   accountID,
		Status:               common.StatusValid,
		Contact:              []string{"mailto:test@example.com"},
		TermsOfServiceAgreed: true,
		Key:                  string(pubKeyPEM),
		CreatedAt:            time.Now(),
		Orders:               fmt.Sprintf("https://acme.test.example.com/acme/account/%d/orders", accountID),
		URL:                  fmt.Sprintf("https://acme.test.example.com/acme/account/%d", accountID),
	}

	err = accountDAO.Save(ctx, account)
	require.NoError(t, err)

	return account
}

// createTestOrderWithPermanentID creates an ACME order with a permanent-identifier
// identifier in READY status, whose authorization an enroll-01 challenge
// validated for the TPM activation names. The challenge carries the record the
// server itself persists for that activation.
func createTestOrderWithPermanentID(t *testing.T, service *handlers.RestService, accountID uint64, permanentID string, activation *enroll01.Activation) *entities.ACMEOrder {
	t.Helper()

	ctx := context.Background()

	orderDAO, err := service.GetStorageFactory().OrderDAO(accountID)
	require.NoError(t, err)

	orderID, err := handlers.GenerateID()
	require.NoError(t, err, "Failed to generate order ID")

	authzID, err := handlers.GenerateID()
	require.NoError(t, err, "Failed to generate authorization ID")
	challengeID, err := handlers.GenerateID()
	require.NoError(t, err, "Failed to generate challenge ID")

	record, err := activation.Record(common.AuthzTypePermanentIdentifier, "test-key-authorization")
	require.NoError(t, err, "Failed to record the enroll-01 activation")

	identifier := entities.ACMEIdentifier{Type: common.AuthzTypePermanentIdentifier, Value: permanentID}
	expires := time.Now().Add(24 * time.Hour).Format(time.RFC3339)
	authzURL := fmt.Sprintf("https://acme.test.example.com/acme/authz/%d", authzID)

	authzDAO, err := service.GetStorageFactory().AuthorizationDAO(accountID)
	require.NoError(t, err)
	err = authzDAO.Save(ctx, &entities.ACMEAuthorization{
		ID:         authzID,
		Identifier: identifier,
		Status:     common.StatusValid,
		Expires:    expires,
		AccountID:  accountID,
		OrderID:    orderID,
		URL:        authzURL,
		Challenges: []entities.ACMEChallenge{{
			ID:                challengeID,
			Type:              common.ChallengeTypeEnroll01,
			Status:            common.StatusValid,
			Token:             fmt.Sprintf("test-token-%d", challengeID),
			AccountID:         accountID,
			AuthorizationID:   authzID,
			URL:               fmt.Sprintf("https://acme.test.example.com/acme/challenge/%d", challengeID),
			DeviceAttestation: record,
		}},
	})
	require.NoError(t, err)

	order := &entities.ACMEOrder{
		ID:             orderID,
		Status:         common.StatusReady,
		Identifiers:    []entities.ACMEIdentifier{identifier},
		Authorizations: []string{authzURL},
		Expires:        expires,
		AccountID:      accountID,
		URL:            fmt.Sprintf("https://acme.test.example.com/acme/order/%d", orderID),
		Finalize:       fmt.Sprintf("https://acme.test.example.com/acme/order/%d/finalize", orderID),
	}

	err = orderDAO.Save(ctx, order)
	require.NoError(t, err)

	return order
}

// createJWSRequestForService creates a signed JWS HTTP request for testing ACME endpoints.
func createJWSRequestForService(t *testing.T, service *handlers.RestService, key *TestKeyPair, url string, payload interface{}, useKID bool, accountID uint64) *http.Request {
	t.Helper()

	nonce, err := service.GetNonceGenerator()()
	require.NoError(t, err)

	kid := ""
	if useKID {
		kid = fmt.Sprintf("https://acme.test.example.com/acme/account/%d", accountID)
	}

	jws, err := createJWS(payload, key.PrivateKey, kid, nonce, url)
	require.NoError(t, err)

	req := httptest.NewRequest(http.MethodPost, url, bytes.NewBufferString(jws))
	req.Header.Set("Content-Type", "application/jose+json")

	return req
}

// extractSerialFromURL extracts the certificate DAO entity ID from a
// certificate URL. Expected format: https://host/acme/cert/<hex-serial>
// (entities.ACMECertificate.Serial is the issued certificate's full serial
// number, hex-encoded -- see pkg/acme/server/handlers/certificate.go's
// CertificateHandler doc comment -- never a decimal number, so this must
// mirror CertificateHandler's own lookup: normalize the hex serial exactly
// as NormalizeSerial does, then hash it into the DAO's uint64 key via
// entities.StringToEntityID, rather than parsing the URL segment as decimal.
func extractSerialFromURL(t *testing.T, certURL string) uint64 {
	t.Helper()

	parts := strings.Split(certURL, "/")
	if len(parts) < 2 {
		t.Fatalf("Invalid certificate URL format: %s", certURL)
	}

	serial, err := entities.NormalizeSerial(parts[len(parts)-1])
	require.NoError(t, err, "Failed to parse serial number from URL: %s", certURL)

	return entities.StringToEntityID(serial)
}

// parseCertificateChain decodes all PEM CERTIFICATE blocks from pemData and
// returns the parsed x509.Certificates in order.
func parseCertificateChain(t *testing.T, pemData []byte) []*x509.Certificate {
	t.Helper()

	var certs []*x509.Certificate
	remaining := pemData

	for len(remaining) > 0 {
		var block *pem.Block
		block, remaining = pem.Decode(remaining)
		if block == nil {
			break
		}

		if block.Type == "CERTIFICATE" {
			cert, err := x509.ParseCertificate(block.Bytes)
			require.NoError(t, err)
			certs = append(certs, cert)
		}
	}

	return certs
}
