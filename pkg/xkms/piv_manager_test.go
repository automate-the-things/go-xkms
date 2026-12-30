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

package xkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"io"
	"math/big"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- Mock PIV Key Generator ---

type mockPIVKeyGenerator struct {
	signer    crypto.Signer
	err       error
	signerErr error // separate error for GetPIVSigner
}

func (m *mockPIVKeyGenerator) GeneratePIVKey(_ pivcert.PIVSlot, _ string, _ string) (crypto.Signer, error) {
	if m.err != nil {
		return nil, m.err
	}
	return m.signer, nil
}

func (m *mockPIVKeyGenerator) GetPIVSigner(_ pivcert.PIVSlot, _ string) (crypto.Signer, error) {
	if m.signerErr != nil {
		return nil, m.signerErr
	}
	if m.err != nil {
		return nil, m.err
	}
	return m.signer, nil
}

// --- failingSigner returns a signer that fails on Sign but has a valid public key ---

type failingSigner struct {
	pub crypto.PublicKey
	err error
}

func (f *failingSigner) Public() crypto.PublicKey {
	return f.pub
}

func (f *failingSigner) Sign(_ io.Reader, _ []byte, _ crypto.SignerOpts) ([]byte, error) {
	return nil, f.err
}

// --- Backend resolver and PIV backend tests ---

func TestSetPIVBackendResolver(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	resolver := func(_ string) (PIVKeyGenerator, error) {
		return &mockPIVKeyGenerator{}, nil
	}

	err = SetPIVBackendResolver(resolver)
	require.NoError(t, err)
}

func TestSetPIVBackendResolver_NotInitialized(t *testing.T) {
	ResetPIV()

	resolver := func(_ string) (PIVKeyGenerator, error) {
		return &mockPIVKeyGenerator{}, nil
	}

	err := SetPIVBackendResolver(resolver)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVNotInitialized)
}

func TestPivBackendWithResolver(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	expectedGen := &mockPIVKeyGenerator{}
	resolver := func(backendName string) (PIVKeyGenerator, error) {
		assert.Equal(t, "test-backend", backendName)
		return expectedGen, nil
	}

	err = SetPIVBackendResolver(resolver)
	require.NoError(t, err)

	gen, err := pivBackend("test-backend")
	require.NoError(t, err)
	assert.Equal(t, expectedGen, gen)
}

func TestPivBackendWithoutResolver(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	gen, err := pivBackend("anything")
	require.NoError(t, err)

	// Should return a softwarePIVKeyGenerator as fallback
	_, ok := gen.(*softwarePIVKeyGenerator)
	assert.True(t, ok, "expected *softwarePIVKeyGenerator fallback, got %T", gen)
}

func TestPivBackendResolverError(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	resolverErr := errors.New("resolver failed")
	resolver := func(_ string) (PIVKeyGenerator, error) {
		return nil, resolverErr
	}

	err = SetPIVBackendResolver(resolver)
	require.NoError(t, err)

	gen, err := pivBackend("test")
	assert.Nil(t, gen)
	require.Error(t, err)
	assert.ErrorIs(t, err, resolverErr)
}

// TestPIVBackendNotInitialized verifies that pivBackend returns
// ErrPIVNotInitialized when the PIV manager singleton is nil.
func TestPIVBackendNotInitialized(t *testing.T) {
	ResetPIV()

	gen, err := pivBackend("any-backend")
	assert.Nil(t, gen)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVNotInitialized)
}

// TestPIVSetBackendResolverNotInitialized covers the nil pivManager guard
// in SetPIVBackendResolver using a test name that matches the coverage regex.
func TestPIVSetBackendResolverNotInitialized(t *testing.T) {
	ResetPIV()

	err := SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return nil, nil
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVNotInitialized)
}

// TestPIVSetBackendResolverSuccess covers the success path of
// SetPIVBackendResolver using a test name that matches the coverage regex.
func TestPIVSetBackendResolverSuccess(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	called := false
	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		called = true
		return &mockPIVKeyGenerator{}, nil
	})
	require.NoError(t, err)

	// Verify the resolver was stored by calling pivBackend
	gen, err := pivBackend("test")
	require.NoError(t, err)
	assert.NotNil(t, gen)
	assert.True(t, called)
}

func TestPivSlotCNMapping(t *testing.T) {
	tests := []struct {
		slot string
		want string
	}{
		{"9a", "piv-9a"},
		{"9c", "piv-9c"},
		{"9d", "piv-9d"},
		{"9e", "piv-9e"},
		{"f9", "piv-f9"},
	}
	for _, tt := range tests {
		t.Run(tt.slot, func(t *testing.T) {
			cn := PivSlotCN(pivcert.PIVSlot(tt.slot))
			assert.Equal(t, tt.want, cn)
		})
	}
}

func TestPivSlotCNMappingRetired(t *testing.T) {
	retiredSlots := []string{
		"82", "83", "84", "85", "86", "87", "88", "89",
		"8a", "8b", "8c", "8d", "8e", "8f",
		"90", "91", "92", "93", "94", "95",
	}
	for _, slot := range retiredSlots {
		t.Run(slot, func(t *testing.T) {
			cn := PivSlotCN(pivcert.PIVSlot(slot))
			assert.Equal(t, "piv-"+slot, cn)
		})
	}
}

func TestPivSlotCNMappingUnknown(t *testing.T) {
	cn := PivSlotCN(pivcert.PIVSlot("xx"))
	assert.Equal(t, "piv-xx", cn)
}

func TestGeneratePIVKeyWithBackendResolver(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"test-backend": store,
		},
	})
	require.NoError(t, err)

	// Generate a real key for the mock generator
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	mockGen := &mockPIVKeyGenerator{signer: key}
	resolver := func(_ string) (PIVKeyGenerator, error) {
		return mockGen, nil
	}

	err = SetPIVBackendResolver(resolver)
	require.NoError(t, err)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "test-backend",
		Slot:      "9a",
		Algorithm: "ecdsap256",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Certificate)
	assert.NotEmpty(t, resp.PublicKey)
	assert.Equal(t, "9a", resp.Slot)

	// Verify cert was stored
	_, certErr := store.Retrieve(pivcert.PIVSlotAuthentication)
	assert.NoError(t, certErr)
}

func TestGeneratePIVCSRWithBackendSigner(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"test-backend": store,
		},
	})
	require.NoError(t, err)

	// Generate a real key
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	mockGen := &mockPIVKeyGenerator{signer: key}
	resolver := func(_ string) (PIVKeyGenerator, error) {
		return mockGen, nil
	}

	err = SetPIVBackendResolver(resolver)
	require.NoError(t, err)

	// First generate a key (creates the cert)
	_, err = GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "test-backend",
		Slot:      "9a",
		Algorithm: "ecdsap256",
	})
	require.NoError(t, err)

	// Now generate a CSR using the same backend
	csrResp, err := GeneratePIVCSR(systemCtx(), &transport.GeneratePIVCSRRequest{
		Backend: "test-backend",
		Slot:    "9a",
		Subject: "Test CSR",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, csrResp.CSR)
	assert.Equal(t, "9a", csrResp.Slot)

	// Parse and verify the CSR signature
	block, _ := pem.Decode(csrResp.CSR)
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "Test CSR", csr.Subject.CommonName)

	err = csr.CheckSignature()
	assert.NoError(t, err)
}

func TestParseCertFormat_ValidFormats(t *testing.T) {
	tests := []struct {
		name   string
		input  string
		wantOK bool
	}{
		{"pem lowercase", "pem", true},
		{"PEM uppercase", "PEM", true},
		{"der lowercase", "der", true},
		{"DER uppercase", "DER", true},
		{"invalid format", "pkcs12", false},
		{"empty string", "", false},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := parseCertFormat(tt.input)
			if tt.wantOK && result < 0 {
				t.Fatalf("expected valid format for %q, got -1", tt.input)
			}
			if !tt.wantOK && result >= 0 {
				t.Fatalf("expected invalid format for %q, got %d", tt.input, result)
			}
		})
	}
}

// --- Mock PIV Certificate Storage ---

type mockPIVCertStorage struct {
	certs     map[pivcert.PIVSlot]*x509.Certificate
	listErr   error
	storeErr  error
	exportErr error
}

func newMockPIVCertStorage() *mockPIVCertStorage {
	return &mockPIVCertStorage{
		certs: make(map[pivcert.PIVSlot]*x509.Certificate),
	}
}

func (m *mockPIVCertStorage) Store(slot pivcert.PIVSlot, cert *x509.Certificate) error {
	if m.storeErr != nil {
		return m.storeErr
	}
	m.certs[slot] = cert
	return nil
}

func (m *mockPIVCertStorage) Retrieve(slot pivcert.PIVSlot) (*x509.Certificate, error) {
	cert, ok := m.certs[slot]
	if !ok {
		return nil, errors.New("certificate not found")
	}
	return cert, nil
}

func (m *mockPIVCertStorage) Delete(slot pivcert.PIVSlot) error {
	if _, ok := m.certs[slot]; !ok {
		return errors.New("certificate not found")
	}
	delete(m.certs, slot)
	return nil
}

func (m *mockPIVCertStorage) List() ([]pivcert.PIVSlotInfo, error) {
	if m.listErr != nil {
		return nil, m.listErr
	}
	var infos []pivcert.PIVSlotInfo
	for slot, cert := range m.certs {
		infos = append(infos, pivcert.PIVSlotInfo{
			Slot:      slot,
			Subject:   cert.Subject.CommonName,
			Issuer:    cert.Issuer.CommonName,
			Algorithm: cert.PublicKeyAlgorithm.String(),
		})
	}
	return infos, nil
}

func (m *mockPIVCertStorage) Import(slot pivcert.PIVSlot, data []byte, format pivcert.CertFormat) error {
	return nil
}

func (m *mockPIVCertStorage) Export(slot pivcert.PIVSlot, format pivcert.CertFormat) ([]byte, error) {
	if m.exportErr != nil {
		return nil, m.exportErr
	}
	cert, ok := m.certs[slot]
	if !ok {
		return nil, errors.New("certificate not found")
	}
	if format == pivcert.FormatPEM {
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), nil
	}
	return cert.Raw, nil
}

func (m *mockPIVCertStorage) Close() error { return nil }

func (m *mockPIVCertStorage) Type() pivcert.PIVStorageType { return "mock" }

// --- PIV Manager lifecycle tests ---

func TestInitializePIV_Success(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)
}

func TestInitializePIV_NilConfig(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nil")
	assert.True(t, errors.Is(err, ErrPIVConfigRequired))
}

func TestInitializePIV_NilStores(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{Stores: nil})
	require.NoError(t, err)
}

// TestPIVInitializeNilConfig covers the nil config error path inside
// pivInitOnce.Do with a test name matching the coverage regex.
func TestPIVInitializeNilConfig(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "nil")
}

func TestRegisterPIVStore_Success(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	store := newMockPIVCertStorage()
	err = RegisterPIVStore("tpm2", store)
	require.NoError(t, err)
}

func TestRegisterPIVStore_NotInitialized(t *testing.T) {
	ResetPIV()

	err := RegisterPIVStore("tpm2", newMockPIVCertStorage())
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVNotInitialized)
}

// TestRegisterPIVStore_ThenRetrieve verifies a registered store can be
// used to store and retrieve certificates through the PIV manager.
func TestRegisterPIVStore_ThenRetrieve(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	store := newMockPIVCertStorage()
	err = RegisterPIVStore("dynamic-backend", store)
	require.NoError(t, err)

	// Verify the registered store is accessible via pivStore
	retrieved, err := pivStore("dynamic-backend")
	require.NoError(t, err)
	assert.Equal(t, store, retrieved)
}

func TestPivStore_Success(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	s, err := pivStore("software")
	require.NoError(t, err)
	assert.NotNil(t, s)
}

func TestPivStore_NotInitialized(t *testing.T) {
	ResetPIV()

	_, err := pivStore("software")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVNotInitialized)
}

func TestPivStore_BackendNotFound(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	_, err = pivStore("nonexistent")
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVBackendNotFound)
}

// --- PIV functional tests ---

func setupPIVWithStore(t *testing.T) *mockPIVCertStorage {
	t.Helper()
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)
	return store
}

// setupPIVWithMockResolver initializes the PIV manager with a store and
// mock key generator resolver. Returns the store and mock generator.
func setupPIVWithMockResolver(t *testing.T) (*mockPIVCertStorage, *mockPIVKeyGenerator) {
	t.Helper()
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	mockGen := &mockPIVKeyGenerator{signer: key}
	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return mockGen, nil
	})
	require.NoError(t, err)

	return store, mockGen
}

// createPIVTestCert generates a self-signed certificate for PIV tests.
func createPIVTestCert(t *testing.T) *x509.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "test-piv-cert"},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	require.NoError(t, err)
	cert, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return cert
}

func TestListPIVSlots_Success(t *testing.T) {
	store := setupPIVWithStore(t)
	cert := createPIVTestCert(t)
	store.certs[pivcert.PIVSlotAuthentication] = cert

	resp, err := ListPIVSlots(systemCtx(), &transport.ListPIVSlotsRequest{
		Backend: "software",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Slots)

	// At least one slot should have a cert
	found := false
	for _, s := range resp.Slots {
		if s.HasCert {
			found = true
			assert.Equal(t, "9a", s.Slot)
		}
	}
	assert.True(t, found)
}

func TestListPIVSlots_MissingBackend(t *testing.T) {
	setupPIVWithStore(t)

	_, err := ListPIVSlots(systemCtx(), &transport.ListPIVSlotsRequest{
		Backend: "nonexistent",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVBackendNotFound)
}

// TestListPIVSlots_StoreListError verifies that ListPIVSlots propagates
// errors from the underlying store's List operation.
func TestListPIVSlots_StoreListError(t *testing.T) {
	store := setupPIVWithStore(t)
	store.listErr = errors.New("list operation failed")

	_, err := ListPIVSlots(systemCtx(), &transport.ListPIVSlotsRequest{
		Backend: "software",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "list operation failed")
}

func TestGetPIVCertificate_Success(t *testing.T) {
	store := setupPIVWithStore(t)
	cert := createPIVTestCert(t)
	store.certs[pivcert.PIVSlotAuthentication] = cert

	resp, err := GetPIVCertificate(systemCtx(), &transport.GetPIVCertificateRequest{
		Backend: "software",
		Slot:    "9a",
		Format:  "pem",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Certificate)
	assert.Equal(t, "9a", resp.Slot)
}

func TestGetPIVCertificate_InvalidSlot(t *testing.T) {
	setupPIVWithStore(t)

	_, err := GetPIVCertificate(systemCtx(), &transport.GetPIVCertificateRequest{
		Backend: "software",
		Slot:    "invalid-slot",
		Format:  "pem",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidSlot)
}

func TestGetPIVCertificate_InvalidFormat(t *testing.T) {
	setupPIVWithStore(t)

	_, err := GetPIVCertificate(systemCtx(), &transport.GetPIVCertificateRequest{
		Backend: "software",
		Slot:    "9a",
		Format:  "pkcs12",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidFormat)
}

func TestGetPIVCertificate_MissingBackend(t *testing.T) {
	setupPIVWithStore(t)

	_, err := GetPIVCertificate(context.Background(), &transport.GetPIVCertificateRequest{
		Backend: "nonexistent",
		Slot:    "9a",
		Format:  "pem",
	})
	require.Error(t, err)
}

// TestGetPIVCertificate_ExportError verifies that GetPIVCertificate propagates
// errors from the underlying store's Export operation.
func TestGetPIVCertificate_ExportError(t *testing.T) {
	store := setupPIVWithStore(t)
	store.exportErr = errors.New("export operation failed")

	_, err := GetPIVCertificate(systemCtx(), &transport.GetPIVCertificateRequest{
		Backend: "software",
		Slot:    "9a",
		Format:  "pem",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "export operation failed")
}

func TestStorePIVCertificate_Success(t *testing.T) {
	setupPIVWithStore(t)

	err := StorePIVCertificate(systemCtx(), &transport.StorePIVCertificateRequest{
		Backend:     "software",
		Slot:        "9a",
		Certificate: []byte("cert-data"),
		Format:      "der",
	})
	require.NoError(t, err)
}

func TestStorePIVCertificate_InvalidSlot(t *testing.T) {
	setupPIVWithStore(t)

	err := StorePIVCertificate(systemCtx(), &transport.StorePIVCertificateRequest{
		Backend:     "software",
		Slot:        "invalid",
		Certificate: []byte("cert-data"),
		Format:      "der",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidSlot)
}

func TestStorePIVCertificate_InvalidFormat(t *testing.T) {
	setupPIVWithStore(t)

	err := StorePIVCertificate(systemCtx(), &transport.StorePIVCertificateRequest{
		Backend:     "software",
		Slot:        "9a",
		Certificate: []byte("cert-data"),
		Format:      "p7b",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidFormat)
}

func TestDeletePIVCertificate_Success(t *testing.T) {
	store := setupPIVWithStore(t)
	cert := createPIVTestCert(t)
	store.certs[pivcert.PIVSlotAuthentication] = cert

	err := DeletePIVCertificate(systemCtx(), &transport.DeletePIVCertificateRequest{
		Backend: "software",
		Slot:    "9a",
	})
	require.NoError(t, err)
}

func TestDeletePIVCertificate_InvalidSlot(t *testing.T) {
	setupPIVWithStore(t)

	err := DeletePIVCertificate(systemCtx(), &transport.DeletePIVCertificateRequest{
		Backend: "software",
		Slot:    "invalid",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidSlot)
}

func TestDeletePIVCertificate_MissingBackend(t *testing.T) {
	setupPIVWithStore(t)

	err := DeletePIVCertificate(context.Background(), &transport.DeletePIVCertificateRequest{
		Backend: "nonexistent",
		Slot:    "9a",
	})
	require.Error(t, err)
}

func TestGeneratePIVKey_Success(t *testing.T) {
	setupPIVWithStore(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "ecdsap256",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Certificate)
	assert.NotEmpty(t, resp.PublicKey)
	assert.Equal(t, "9a", resp.Slot)
}

// countingPIVKeyGenerator counts the key generations it is asked for.
type countingPIVKeyGenerator struct {
	mockPIVKeyGenerator
	generated int
}

func (c *countingPIVKeyGenerator) GeneratePIVKey(slot pivcert.PIVSlot, algorithm, cn string) (crypto.Signer, error) {
	c.generated++
	return c.mockPIVKeyGenerator.GeneratePIVKey(slot, algorithm, cn)
}

// An identity-free call is refused before any key is generated, so the slot's
// key and certificate are unchanged whatever output format is asked for.
func TestGeneratePIVKey_NoIdentityLeavesTheSlotUnchanged(t *testing.T) {
	store, mockGen := setupPIVWithMockResolver(t)
	gen := &countingPIVKeyGenerator{mockPIVKeyGenerator: *mockGen}
	require.NoError(t, SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return gen, nil
	}))
	cert := createPIVTestCert(t)
	store.certs[pivcert.PIVSlotAuthentication] = cert

	for _, format := range []string{"", PIVOutputSelfSigned, PIVOutputPublicKey, PIVOutputCSR, PIVOutputCASigned} {
		resp, err := GeneratePIVKey(context.Background(), &transport.GeneratePIVKeyRequest{
			Backend:      "software",
			Slot:         "9a",
			Algorithm:    "ecdsap256",
			OutputFormat: format,
		})
		require.ErrorIs(t, err, auth.ErrUnauthenticated, "format %q", format)
		assert.Nil(t, resp, "format %q", format)
	}
	assert.Zero(t, gen.generated, "no slot key was generated")
	assert.Same(t, cert, store.certs[pivcert.PIVSlotAuthentication], "the slot certificate is unchanged")
	assert.Len(t, store.certs, 1)
}

func TestGeneratePIVKey_DefaultAlgorithm(t *testing.T) {
	setupPIVWithStore(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend: "software",
		Slot:    "9c",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Certificate)
	assert.NotEmpty(t, resp.PublicKey)
	assert.Equal(t, "9c", resp.Slot)
}

func TestGeneratePIVKey_WithSubject(t *testing.T) {
	setupPIVWithStore(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "ecdsap256",
		Subject:   "My Custom Subject",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Certificate)

	// Parse the certificate and verify subject
	block, _ := pem.Decode(resp.Certificate)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "My Custom Subject", cert.Subject.CommonName)
}

func TestGeneratePIVKey_InvalidSlot(t *testing.T) {
	setupPIVWithStore(t)

	_, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "invalid",
		Algorithm: "ecdsap256",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidSlot)
}

func TestGeneratePIVKey_InvalidAlgorithm(t *testing.T) {
	setupPIVWithStore(t)

	_, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "invalid-algo",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidAlgorithm)
}

func TestGeneratePIVKey_MissingBackend(t *testing.T) {
	setupPIVWithStore(t)

	_, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "nonexistent",
		Slot:      "9a",
		Algorithm: "ecdsap256",
	})
	require.Error(t, err)
}

// TestGeneratePIVKey_BackendResolverError verifies that GeneratePIVKey
// propagates errors from the backend resolver.
func TestGeneratePIVKey_BackendResolverError(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	resolverErr := errors.New("backend unavailable")
	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return nil, resolverErr
	})
	require.NoError(t, err)

	_, err = GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "ecdsap256",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, resolverErr)
}

// TestGeneratePIVKey_GeneratorError verifies that GeneratePIVKey propagates
// errors from the PIVKeyGenerator.GeneratePIVKey method.
func TestGeneratePIVKey_GeneratorError(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	genErr := errors.New("key generation failed")
	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return &mockPIVKeyGenerator{err: genErr}, nil
	})
	require.NoError(t, err)

	_, err = GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "ecdsap256",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, genErr)
}

func TestGeneratePIVKey_NilSignerIsAnError(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	// A generator that reports success but returns no signer.
	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return &mockPIVKeyGenerator{}, nil
	})
	require.NoError(t, err)

	for _, format := range []string{PIVOutputSelfSigned, PIVOutputPublicKey, PIVOutputCSR} {
		t.Run(format, func(t *testing.T) {
			resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
				Backend:      "software",
				Slot:         "9a",
				Algorithm:    "ecdsap256",
				OutputFormat: format,
			})
			require.ErrorIs(t, err, ErrPIVSignerNotAvailable)
			assert.Contains(t, err.Error(), "key generator returned no signer")
			assert.Nil(t, resp)
		})
	}
}

// TestGeneratePIVKey_StoreError verifies that GeneratePIVKey propagates
// errors from the certificate store's Store operation.
func TestGeneratePIVKey_StoreError(t *testing.T) {
	store, _ := setupPIVWithMockResolver(t)
	store.storeErr = errors.New("store write failed")

	_, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "ecdsap256",
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "store write failed")
}

// TestGeneratePIVKey_CreateCertificateError verifies that GeneratePIVKey
// propagates errors from x509.CreateCertificate when the signer fails during signing.
func TestGeneratePIVKey_CreateCertificateError(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	// Create a signer with a valid public key but a failing Sign method.
	// x509.CreateCertificate will call Sign and receive this error.
	realKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signErr := errors.New("signing operation failed")
	brokenSigner := &failingSigner{
		pub: &realKey.PublicKey,
		err: signErr,
	}

	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return &mockPIVKeyGenerator{signer: brokenSigner}, nil
	})
	require.NoError(t, err)

	_, err = GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "ecdsap256",
	})
	require.Error(t, err)
}

func TestGeneratePIVCSR_Success(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	// Create a persistent mock generator so CSR can find the signer
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	mockGen := &mockPIVKeyGenerator{signer: key}
	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return mockGen, nil
	})
	require.NoError(t, err)

	// Generate key first (required for CSR to find signer)
	_, err = GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "ecdsap256",
	})
	require.NoError(t, err)

	resp, err := GeneratePIVCSR(systemCtx(), &transport.GeneratePIVCSRRequest{
		Backend: "software",
		Slot:    "9a",
		Subject: "Test CSR Subject",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.CSR)
	assert.Equal(t, "9a", resp.Slot)
}

func TestGeneratePIVCSR_DefaultSubject(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	mockGen := &mockPIVKeyGenerator{signer: key}
	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return mockGen, nil
	})
	require.NoError(t, err)

	// Generate key first
	_, err = GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend: "software",
		Slot:    "9a",
	})
	require.NoError(t, err)

	resp, err := GeneratePIVCSR(systemCtx(), &transport.GeneratePIVCSRRequest{
		Backend: "software",
		Slot:    "9a",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.CSR)

	// Parse the CSR and verify the default subject
	block, _ := pem.Decode(resp.CSR)
	require.NotNil(t, block)
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	assert.Contains(t, csr.Subject.CommonName, "PIV Slot 9a")
}

func TestGeneratePIVCSR_InvalidSlot(t *testing.T) {
	setupPIVWithStore(t)

	_, err := GeneratePIVCSR(systemCtx(), &transport.GeneratePIVCSRRequest{
		Backend: "software",
		Slot:    "invalid",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidSlot)
}

func TestGeneratePIVCSR_MissingBackend(t *testing.T) {
	setupPIVWithStore(t)

	_, err := GeneratePIVCSR(context.Background(), &transport.GeneratePIVCSRRequest{
		Backend: "nonexistent",
		Slot:    "9a",
	})
	require.Error(t, err)
}

// TestGeneratePIVCSR_BackendResolverError verifies that GeneratePIVCSR
// propagates errors from the backend resolver.
func TestGeneratePIVCSR_BackendResolverError(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	resolverErr := errors.New("backend unavailable for CSR")
	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return nil, resolverErr
	})
	require.NoError(t, err)

	_, err = GeneratePIVCSR(systemCtx(), &transport.GeneratePIVCSRRequest{
		Backend: "software",
		Slot:    "9a",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, resolverErr)
}

// TestGeneratePIVCSR_SignerError verifies that GeneratePIVCSR propagates
// errors from the PIVKeyGenerator.GetPIVSigner method.
func TestGeneratePIVCSR_SignerError(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	signerErr := errors.New("signer unavailable")
	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return &mockPIVKeyGenerator{signerErr: signerErr}, nil
	})
	require.NoError(t, err)

	_, err = GeneratePIVCSR(systemCtx(), &transport.GeneratePIVCSRRequest{
		Backend: "software",
		Slot:    "9a",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, signerErr)
}

// TestGeneratePIVCSR_CreateCSRError verifies that GeneratePIVCSR propagates
// errors from x509.CreateCertificateRequest when the signer fails during signing.
func TestGeneratePIVCSR_CreateCSRError(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	// Create a signer with a valid public key but a failing Sign method.
	// x509.CreateCertificateRequest will call Sign and receive this error.
	realKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signErr := errors.New("csr signing failed")
	brokenSigner := &failingSigner{
		pub: &realKey.PublicKey,
		err: signErr,
	}

	err = SetPIVBackendResolver(func(_ string) (PIVKeyGenerator, error) {
		return &mockPIVKeyGenerator{signer: brokenSigner}, nil
	})
	require.NoError(t, err)

	_, err = GeneratePIVCSR(context.Background(), &transport.GeneratePIVCSRRequest{
		Backend: "software",
		Slot:    "9a",
		Subject: "Test CSR",
	})
	require.Error(t, err)
}

func TestImportPIVCertificate_DelegatesToStore(t *testing.T) {
	setupPIVWithStore(t)

	err := ImportPIVCertificate(systemCtx(), &transport.StorePIVCertificateRequest{
		Backend:     "software",
		Slot:        "9a",
		Certificate: []byte("cert-data"),
		Format:      "der",
	})
	require.NoError(t, err)
}

func TestExportPIVCertificate_DelegatesToGetPIVCertificate(t *testing.T) {
	store := setupPIVWithStore(t)
	cert := createPIVTestCert(t)
	store.certs[pivcert.PIVSlotAuthentication] = cert

	resp, err := ExportPIVCertificate(systemCtx(), &transport.GetPIVCertificateRequest{
		Backend: "software",
		Slot:    "9a",
		Format:  "der",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Certificate)
}

func TestResetPIV_ClearsState(t *testing.T) {
	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	// May error if already initialized from prior tests
	_ = err

	ResetPIV()

	// After reset, pivStore should return not initialized
	_, err = pivStore("software")
	assert.ErrorIs(t, err, ErrPIVNotInitialized)
}

func TestGeneratePIVKey_RSA2048(t *testing.T) {
	setupPIVWithStore(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "rsa2048",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Certificate)
	assert.NotEmpty(t, resp.PublicKey)
}

func TestGeneratePIVKey_Ed25519(t *testing.T) {
	setupPIVWithStore(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9d",
		Algorithm: "ed25519",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Certificate)
	assert.NotEmpty(t, resp.PublicKey)
}

func TestGetPIVCertificate_DERFormat(t *testing.T) {
	store := setupPIVWithStore(t)
	cert := createPIVTestCert(t)
	store.certs[pivcert.PIVSlotAuthentication] = cert

	resp, err := GetPIVCertificate(systemCtx(), &transport.GetPIVCertificateRequest{
		Backend: "software",
		Slot:    "9a",
		Format:  "DER",
	})
	require.NoError(t, err)
	assert.NotEmpty(t, resp.Certificate)
	assert.Equal(t, "DER", resp.Format)
}

// ========================================================================
// Output Format Tests
// ========================================================================

func TestGeneratePIVKey_OutputFormat_PublicKeyOnly(t *testing.T) {
	store, _ := setupPIVWithMockResolver(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		OutputFormat: "public-key",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	// PublicKey should be set.
	assert.NotEmpty(t, resp.PublicKey)
	block, _ := pem.Decode(resp.PublicKey)
	require.NotNil(t, block)
	assert.Equal(t, "PUBLIC KEY", block.Type)

	// Certificate and CSR should be empty.
	assert.Empty(t, resp.Certificate)
	assert.Empty(t, resp.CSR)

	// No cert should have been stored.
	_, err = store.Retrieve(pivcert.PIVSlotAuthentication)
	assert.Error(t, err, "expected no cert stored for public-key output")
}

func TestGeneratePIVKey_OutputFormat_CSR(t *testing.T) {
	setupPIVWithMockResolver(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		Subject:      "CSR Test Subject",
		OutputFormat: "csr",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	// CSR and PublicKey should be set, Certificate should be empty.
	assert.NotEmpty(t, resp.CSR)
	assert.NotEmpty(t, resp.PublicKey)
	assert.Empty(t, resp.Certificate)

	// Parse the CSR PEM and verify it is valid PKCS#10 with correct subject.
	block, _ := pem.Decode(resp.CSR)
	require.NotNil(t, block)
	assert.Equal(t, "CERTIFICATE REQUEST", block.Type)

	csr, err := x509.ParseCertificateRequest(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "CSR Test Subject", csr.Subject.CommonName)

	err = csr.CheckSignature()
	assert.NoError(t, err)
}

func TestGeneratePIVKey_OutputFormat_SelfSigned(t *testing.T) {
	store, _ := setupPIVWithMockResolver(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		OutputFormat: "self-signed",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	// Same behavior as default (empty OutputFormat): certificate and public key set.
	assert.NotEmpty(t, resp.Certificate)
	assert.NotEmpty(t, resp.PublicKey)
	assert.Empty(t, resp.CSR)
	assert.Empty(t, resp.ChainPEM)

	// Cert should be stored.
	_, err = store.Retrieve(pivcert.PIVSlotAuthentication)
	assert.NoError(t, err)
}

// TestGeneratePIVKey_SelfSigned_KeyUsageMatchesSlotMetadata locks in that
// pivGenerateSelfSigned (the entry point behind GeneratePIVKey's default and
// "self-signed" output formats) takes its KeyUsage/ExtKeyUsage from
// pivcert.DefaultSlotMetadata rather than a hand-rolled copy. It reads the
// slot metadata live rather than hardcoding the expected flags, so a change
// to a PIV slot's certificate policy is observable here without editing this
// test — exactly like TestSelfSignExistingPIVKey_KeyUsageMatchesSlotMetadata
// observes the same change through the OTHER self-sign entry point. Both
// entry points share one implementation (buildAndStoreSelfSigned); this pair
// of tests is what stops them from drifting apart again.
func TestGeneratePIVKey_SelfSigned_KeyUsageMatchesSlotMetadata(t *testing.T) {
	setupPIVWithMockResolver(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9c",
		Algorithm: "ecdsap256",
	})
	require.NoError(t, err)

	slot, err := pivcert.ParseSlot("9c")
	require.NoError(t, err)
	meta, err := pivcert.DefaultSlotMetadata(slot)
	require.NoError(t, err)

	block, _ := pem.Decode(resp.Certificate)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	assert.Equal(t, meta.KeyUsage, cert.KeyUsage)
	assert.ElementsMatch(t, meta.ExtKeyUsage, cert.ExtKeyUsage)
	assert.True(t, cert.BasicConstraintsValid)
}

func TestGeneratePIVKey_OutputFormat_Invalid(t *testing.T) {
	setupPIVWithMockResolver(t)

	_, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		OutputFormat: "invalid",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidOutputFormat)
}

func TestGeneratePIVKey_OutputFormat_EmptyDefault(t *testing.T) {
	store, _ := setupPIVWithMockResolver(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:   "software",
		Slot:      "9a",
		Algorithm: "ecdsap256",
		// OutputFormat intentionally empty - should default to self-signed.
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	assert.NotEmpty(t, resp.Certificate)
	assert.NotEmpty(t, resp.PublicKey)

	// Verify it produced a self-signed certificate.
	block, _ := pem.Decode(resp.Certificate)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, cert.Subject.String(), cert.Issuer.String(), "expected self-signed (subject == issuer)")

	// Cert should be stored.
	_, err = store.Retrieve(pivcert.PIVSlotAuthentication)
	assert.NoError(t, err)
}

// testCASignFunc is a PIVCASignFunc that creates a test CA-signed certificate.
func testCASignFunc(_ context.Context, csrPEM []byte, _ string, validityDays int) ([]byte, []byte, error) {
	block, _ := pem.Decode(csrPEM)
	if block == nil {
		return nil, nil, errors.New("invalid CSR PEM")
	}
	csr, err := x509.ParseCertificateRequest(block.Bytes)
	if err != nil {
		return nil, nil, err
	}

	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}

	caTemplate := &x509.Certificate{
		SerialNumber:          big.NewInt(100),
		Subject:               pkix.Name{CommonName: "Test CA"},
		IsCA:                  true,
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(10 * 365 * 24 * time.Hour),
		BasicConstraintsValid: true,
		KeyUsage:              x509.KeyUsageCertSign,
	}
	caCertDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}
	caCert, err := x509.ParseCertificate(caCertDER)
	if err != nil {
		return nil, nil, err
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      csr.Subject,
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(time.Duration(validityDays) * 24 * time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
	}
	certDER, err := x509.CreateCertificate(rand.Reader, template, caCert, csr.PublicKey, caKey)
	if err != nil {
		return nil, nil, err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caCertDER})
	return certPEM, chainPEM, nil
}

func TestGeneratePIVKey_OutputFormat_CASigned_Success(t *testing.T) {
	store, _ := setupPIVWithMockResolver(t)

	err := SetPIVCASignFunc(testCASignFunc)
	require.NoError(t, err)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		Subject:      "CA-Signed Test",
		OutputFormat: "ca-signed",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	// Certificate, PublicKey, CSR, and ChainPEM should all be set.
	assert.NotEmpty(t, resp.Certificate)
	assert.NotEmpty(t, resp.PublicKey)
	assert.NotEmpty(t, resp.CSR)
	assert.NotEmpty(t, resp.ChainPEM)

	// Parse the certificate and verify it was signed by the test CA.
	block, _ := pem.Decode(resp.Certificate)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "CA-Signed Test", cert.Subject.CommonName)
	assert.Equal(t, "Test CA", cert.Issuer.CommonName)
	assert.NotEqual(t, cert.Subject.String(), cert.Issuer.String(), "expected CA-signed, not self-signed")

	// Verify chain contains the CA cert.
	chainBlock, _ := pem.Decode(resp.ChainPEM)
	require.NotNil(t, chainBlock)
	caCert, err := x509.ParseCertificate(chainBlock.Bytes)
	require.NoError(t, err)
	assert.Equal(t, "Test CA", caCert.Subject.CommonName)

	// Cert should have been stored.
	stored, err := store.Retrieve(pivcert.PIVSlotAuthentication)
	require.NoError(t, err)
	assert.Equal(t, cert.SerialNumber.Int64(), stored.SerialNumber.Int64())
}

func TestGeneratePIVKey_OutputFormat_CASigned_NoCAFunc(t *testing.T) {
	setupPIVWithMockResolver(t)
	// Do not call SetPIVCASignFunc - caSignFunc is nil.

	_, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		OutputFormat: "ca-signed",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVCASignFuncNotSet)
}

func TestGeneratePIVKey_OutputFormat_CASigned_CAError(t *testing.T) {
	setupPIVWithMockResolver(t)

	caErr := errors.New("ca signing failed")
	err := SetPIVCASignFunc(func(_ context.Context, _ []byte, _ string, _ int) ([]byte, []byte, error) {
		return nil, nil, caErr
	})
	require.NoError(t, err)

	_, err = GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		OutputFormat: "ca-signed",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, caErr)
}

// TestGeneratePIVKey_OutputFormat_CASigned_InvalidCertificatePEM proves that
// a CA sign function returning bytes that are not a PEM-encoded certificate
// fails with the typed ErrPIVInvalidCACertificate sentinel, reachable with
// errors.Is, rather than an inline error (#700).
func TestGeneratePIVKey_OutputFormat_CASigned_InvalidCertificatePEM(t *testing.T) {
	setupPIVWithMockResolver(t)

	err := SetPIVCASignFunc(func(_ context.Context, _ []byte, _ string, _ int) ([]byte, []byte, error) {
		return []byte("not a PEM certificate"), nil, nil
	})
	require.NoError(t, err)

	_, err = GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		OutputFormat: "ca-signed",
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidCACertificate)
}

func TestGeneratePIVKey_ValidityDays_SelfSigned(t *testing.T) {
	setupPIVWithMockResolver(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		ValidityDays: 365,
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	block, _ := pem.Decode(resp.Certificate)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	// Verify NotAfter is approximately 365 days from now (within 1 minute tolerance).
	expected := time.Now().Add(365 * 24 * time.Hour)
	diff := cert.NotAfter.Sub(expected)
	if diff < 0 {
		diff = -diff
	}
	assert.Less(t, diff, time.Minute, "NotAfter should be ~365 days from now")
}

func TestGeneratePIVKey_ValidityDays_Default(t *testing.T) {
	setupPIVWithMockResolver(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		ValidityDays: 0, // Should use 10-year default.
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	block, _ := pem.Decode(resp.Certificate)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	// Verify NotAfter is approximately 10 years from now (within 1 minute tolerance).
	expected := time.Now().Add(10 * 365 * 24 * time.Hour)
	diff := cert.NotAfter.Sub(expected)
	if diff < 0 {
		diff = -diff
	}
	assert.Less(t, diff, time.Minute, "NotAfter should be ~10 years from now")
}

func TestGeneratePIVKey_SubjectFields(t *testing.T) {
	setupPIVWithMockResolver(t)

	resp, err := GeneratePIVKey(systemCtx(), &transport.GeneratePIVKeyRequest{
		Backend:      "software",
		Slot:         "9a",
		Algorithm:    "ecdsap256",
		Subject:      "Custom CN",
		Organization: "Test Org",
		Country:      "US",
	})
	require.NoError(t, err)
	require.NotNil(t, resp)

	block, _ := pem.Decode(resp.Certificate)
	require.NotNil(t, block)
	cert, err := x509.ParseCertificate(block.Bytes)
	require.NoError(t, err)

	assert.Equal(t, "Custom CN", cert.Subject.CommonName)
	require.Len(t, cert.Subject.Organization, 1)
	assert.Equal(t, "Test Org", cert.Subject.Organization[0])
	require.Len(t, cert.Subject.Country, 1)
	assert.Equal(t, "US", cert.Subject.Country[0])
}

// ========================================================================
// PIVCASignFunc Tests
// ========================================================================

func TestSetPIVCASignFunc_Success(t *testing.T) {
	ResetPIV()
	t.Cleanup(func() { ResetPIV() })

	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	err = SetPIVCASignFunc(func(_ context.Context, _ []byte, _ string, _ int) ([]byte, []byte, error) {
		return nil, nil, nil
	})
	require.NoError(t, err)
}

func TestSetPIVCASignFunc_NotInitialized(t *testing.T) {
	ResetPIV()

	err := SetPIVCASignFunc(func(_ context.Context, _ []byte, _ string, _ int) ([]byte, []byte, error) {
		return nil, nil, nil
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVNotInitialized)
}

// ========================================================================
// pivSlotToCAProfile Tests
// ========================================================================

func TestPivSlotToCAProfile(t *testing.T) {
	tests := []struct {
		slot     string
		expected string
	}{
		{"9a", "piv-authentication"},
		{"9c", "piv-signature"},
		{"9d", "piv-key-management"},
		{"9e", "piv-card-auth"},
	}

	for _, tt := range tests {
		t.Run(tt.slot, func(t *testing.T) {
			profile, ok := pivSlotToCAProfile[tt.slot]
			require.True(t, ok, "expected slot %q in pivSlotToCAProfile", tt.slot)
			assert.Equal(t, tt.expected, profile)
		})
	}

	// Unknown slot should not be present in the map; code defaults to "piv-authentication".
	_, ok := pivSlotToCAProfile["ff"]
	assert.False(t, ok, "unknown slot should not be in pivSlotToCAProfile")
}

// ========================================================================
// SelfSignExistingPIVKey / buildAndStoreSelfSigned Tests
// ========================================================================

// setupPIVAndServiceForSelfSign initializes both the PIV manager (with a
// certificate store registered under "software") and the xkms service (with
// a software key-provider backend), mirroring the wiring InitPIVBackendResolver
// would produce in production.
func setupPIVAndServiceForSelfSign(t *testing.T) (*mockPIVCertStorage, *mockKeyStore) {
	t.Helper()
	ResetPIV()
	t.Cleanup(ResetPIV)

	store := newMockPIVCertStorage()
	err := InitializePIV(&PIVManagerConfig{
		Stores: map[string]pivcert.PIVCertificateStorage{
			"software": store,
		},
	})
	require.NoError(t, err)

	software, _ := setupService(t)
	return store, software
}

func TestSelfSignExistingPIVKey_Success(t *testing.T) {
	store, software := setupPIVAndServiceForSelfSign(t)
	ctx := systemCtx()

	slot, err := pivcert.ParseSlot("9a")
	require.NoError(t, err)
	cn := PivSlotCN(slot)

	_, err = software.GenerateECDSA(ctx, &types.KeyAttributes{CN: cn, KeyAlgorithm: x509.ECDSA})
	require.NoError(t, err)

	certPEM, err := SelfSignExistingPIVKey(ctx, "software", "9a", "My Existing Key", 30)
	require.NoError(t, err)
	assert.Contains(t, certPEM, "BEGIN CERTIFICATE")

	stored, ok := store.certs[slot]
	require.True(t, ok, "expected certificate to be stored in the PIV slot")
	assert.Equal(t, "My Existing Key", stored.Subject.CommonName)
}

// TestSelfSignExistingPIVKey_SigningIsAGatedKeyUse covers finding 8:
// self-signing an existing slot signs with the slot key through the
// key-use gate, so a failing audit sink refuses it before any certificate
// is stored, and a working one records the signature as one use of the
// slot key.
func TestSelfSignExistingPIVKey_SigningIsAGatedKeyUse(t *testing.T) {
	store, software := setupPIVAndServiceForSelfSign(t)
	ctx := systemCtx()
	svc, err := Get()
	require.NoError(t, err)

	slot, err := pivcert.ParseSlot("9a")
	require.NoError(t, err)
	cn := PivSlotCN(slot)
	_, err = software.GenerateECDSA(ctx, &types.KeyAttributes{CN: cn, KeyAlgorithm: x509.ECDSA})
	require.NoError(t, err)

	svc.SetKeyUseAuditLogger(&audittest.Failing{Err: errors.New("audit chain unavailable")})
	_, err = SelfSignExistingPIVKey(ctx, "software", "9a", "Gated", 30)
	require.Error(t, err, "a signature that cannot be recorded is refused")
	_, stored := store.certs[slot]
	assert.False(t, stored, "no certificate is stored for a refused signature")

	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)
	_, err = SelfSignExistingPIVKey(ctx, "software", "9a", "Gated", 30)
	require.NoError(t, err)
	events := keyUseEvents(rec, cn)
	require.Len(t, events, 1, "the self-signature is one recorded use of the slot key")
	assert.Equal(t, audit.OutcomeAllow, events[0].Outcome)
}

// TestSelfSignExistingPIVKey_EventIsUnderTheSlotKeyTenant pins that the event
// of a self-signature is stored under the tenant that owns the slot key, the
// system tenant, and names the caller, whose own tenant is another one.
func TestSelfSignExistingPIVKey_EventIsUnderTheSlotKeyTenant(t *testing.T) {
	_, software := setupPIVAndServiceForSelfSign(t)
	svc, err := Get()
	require.NoError(t, err)
	slot, err := pivcert.ParseSlot("9a")
	require.NoError(t, err)
	cn := PivSlotCN(slot)
	_, err = software.GenerateECDSA(context.Background(), &types.KeyAttributes{CN: cn, KeyAlgorithm: x509.ECDSA})
	require.NoError(t, err)
	rec := &audittest.Recorder{}
	svc.SetKeyUseAuditLogger(rec)

	ctx := identityCtx("acme")
	_, err = SelfSignExistingPIVKey(ctx, "software", "9a", "Caller", 30)
	require.NoError(t, err)

	records := rec.Records()
	require.Len(t, records, 1)
	assert.Equal(t, KeyUseAuditAction, records[0].Action)
	assert.Equal(t, qrdbsdk.SystemTenantID, records[0].TenantID)
	assert.Equal(t, qrdbsdk.SystemTenantID, records[0].Attributes["tenant"])
	assert.Equal(t, "caller", records[0].Actor)
	assert.Equal(t, "acme", auth.GetIdentity(ctx).TenantID, "the caller's identity is not changed")
}

func TestSelfSignExistingPIVKey_DefaultCommonNameWhenEmpty(t *testing.T) {
	store, software := setupPIVAndServiceForSelfSign(t)
	ctx := systemCtx()

	slot, err := pivcert.ParseSlot("9c")
	require.NoError(t, err)
	cn := PivSlotCN(slot)

	_, err = software.GenerateECDSA(ctx, &types.KeyAttributes{CN: cn, KeyAlgorithm: x509.ECDSA})
	require.NoError(t, err)

	certPEM, err := SelfSignExistingPIVKey(ctx, "software", "9c", "", 0)
	require.NoError(t, err)
	assert.Contains(t, certPEM, "BEGIN CERTIFICATE")

	stored, ok := store.certs[slot]
	require.True(t, ok)
	assert.Equal(t, pivcert.SlotName(slot), stored.Subject.CommonName)
}

// TestSelfSignExistingPIVKey_KeyUsageMatchesSlotMetadata is the counterpart
// to TestGeneratePIVKey_SelfSigned_KeyUsageMatchesSlotMetadata: it proves the
// "self-sign an existing key" entry point reads the same live
// pivcert.DefaultSlotMetadata, not a copy hand-rolled at this call site.
func TestSelfSignExistingPIVKey_KeyUsageMatchesSlotMetadata(t *testing.T) {
	store, software := setupPIVAndServiceForSelfSign(t)
	ctx := systemCtx()

	slot, err := pivcert.ParseSlot("9c")
	require.NoError(t, err)
	cn := PivSlotCN(slot)

	_, err = software.GenerateECDSA(ctx, &types.KeyAttributes{CN: cn, KeyAlgorithm: x509.ECDSA})
	require.NoError(t, err)

	_, err = SelfSignExistingPIVKey(ctx, "software", "9c", "", 0)
	require.NoError(t, err)

	meta, err := pivcert.DefaultSlotMetadata(slot)
	require.NoError(t, err)

	stored, ok := store.certs[slot]
	require.True(t, ok, "expected certificate to be stored in the PIV slot")

	assert.Equal(t, meta.KeyUsage, stored.KeyUsage)
	assert.ElementsMatch(t, meta.ExtKeyUsage, stored.ExtKeyUsage)
	assert.True(t, stored.BasicConstraintsValid)
}

func TestSelfSignExistingPIVKey_InvalidSlot(t *testing.T) {
	setupPIVAndServiceForSelfSign(t)

	_, err := SelfSignExistingPIVKey(systemCtx(), "software", "not-a-slot", "", 30)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVInvalidSlot)
}

func TestSelfSignExistingPIVKey_ListKeysError(t *testing.T) {
	_, software := setupPIVAndServiceForSelfSign(t)
	software.listKeysErr = errors.New("backend unavailable")

	_, err := SelfSignExistingPIVKey(systemCtx(), "software", "9a", "", 30)
	require.Error(t, err)
	assert.EqualError(t, err, "backend unavailable")
}

func TestSelfSignExistingPIVKey_KeyNotFound(t *testing.T) {
	setupPIVAndServiceForSelfSign(t)

	// No key was ever generated with the "piv-9a" CN, so the lookup by slot
	// CN in the backend's key list comes up empty.
	_, err := SelfSignExistingPIVKey(systemCtx(), "software", "9a", "", 30)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVNotInitialized)
}

func TestSelfSignExistingPIVKey_PIVStoreNotRegistered(t *testing.T) {
	ResetPIV()
	t.Cleanup(ResetPIV)
	err := InitializePIV(&PIVManagerConfig{})
	require.NoError(t, err)

	software, _ := setupService(t)
	ctx := systemCtx()

	slot, err := pivcert.ParseSlot("9d")
	require.NoError(t, err)
	cn := PivSlotCN(slot)
	_, err = software.GenerateECDSA(ctx, &types.KeyAttributes{CN: cn, KeyAlgorithm: x509.ECDSA})
	require.NoError(t, err)

	// The key exists and signs fine, but no PIV certificate store is
	// registered for "software", so buildAndStoreSelfSigned's pivStore
	// lookup fails.
	_, err = SelfSignExistingPIVKey(ctx, "software", "9d", "", 30)
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrPIVBackendNotFound)
}

func TestSelfSignExistingPIVKey_StoreFailure(t *testing.T) {
	store, software := setupPIVAndServiceForSelfSign(t)
	store.storeErr = errors.New("slot write failed")

	ctx := systemCtx()
	slot, err := pivcert.ParseSlot("9e")
	require.NoError(t, err)
	cn := PivSlotCN(slot)
	_, err = software.GenerateECDSA(ctx, &types.KeyAttributes{CN: cn, KeyAlgorithm: x509.ECDSA})
	require.NoError(t, err)

	_, err = SelfSignExistingPIVKey(ctx, "software", "9e", "", 30)
	require.Error(t, err)
	assert.EqualError(t, err, "slot write failed")
}
