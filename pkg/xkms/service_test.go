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
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"math/big"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/signing/store"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockKeyStore is a mock implementation of Backend for testing
type mockKeyStore struct {
	name     string
	keys     map[string]crypto.PrivateKey
	keyAttrs map[string]*types.KeyAttributes
	certs    map[string]*x509.Certificate
	// certChain holds a per-key chain for tests that need GetCertChain to
	// succeed; when nil (the zero value), SaveCertChain/GetCertChain keep
	// returning "not implemented", matching every test that predates chain
	// support here.
	certChain   map[string][]*x509.Certificate
	backend     types.KeyProvider
	closeError  error
	listKeysErr error
	// listCertsErr, when set, is returned by ListCerts.
	listCertsErr error
	// storeType overrides Type()'s default of StoreSoftware when set.
	storeType types.StoreType
	// generateErr, when set, is returned by GenerateECDSA instead of a key.
	generateErr error
}

func newMockKeyStore(name string) *mockKeyStore {
	return &mockKeyStore{
		name:     name,
		keys:     make(map[string]crypto.PrivateKey),
		keyAttrs: make(map[string]*types.KeyAttributes),
		certs:    make(map[string]*x509.Certificate),
	}
}

func (m *mockKeyStore) GenerateRSA(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	m.keys[attrs.CN] = key
	m.keyAttrs[attrs.CN] = attrs
	return key, nil
}

func (m *mockKeyStore) GenerateECDSA(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if m.generateErr != nil {
		return nil, m.generateErr
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	m.keys[attrs.CN] = key
	m.keyAttrs[attrs.CN] = attrs
	return key, nil
}

func (m *mockKeyStore) GenerateEd25519(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, err
	}
	m.keys[attrs.CN] = priv
	m.keyAttrs[attrs.CN] = attrs
	return priv, nil
}

func (m *mockKeyStore) GetKey(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, ok := m.keys[attrs.CN]
	if !ok {
		return nil, errors.New("key not found")
	}
	return key, nil
}

func (m *mockKeyStore) DeleteKey(_ context.Context, attrs *types.KeyAttributes) error {
	if _, ok := m.keys[attrs.CN]; !ok {
		return errors.New("key not found")
	}
	delete(m.keys, attrs.CN)
	delete(m.keyAttrs, attrs.CN)
	return nil
}

func (m *mockKeyStore) ListKeys(_ context.Context) ([]*types.KeyAttributes, error) {
	if m.listKeysErr != nil {
		return nil, m.listKeysErr
	}
	attrs := make([]*types.KeyAttributes, 0, len(m.keys))
	for cn := range m.keys {
		if a, ok := m.keyAttrs[cn]; ok {
			attrs = append(attrs, a)
		} else {
			attrs = append(attrs, &types.KeyAttributes{CN: cn})
		}
	}
	return attrs, nil
}

func (m *mockKeyStore) RotateKey(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, errors.New("not implemented")
}

func (m *mockKeyStore) Signer(_ context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	key, err := m.GetKey(context.Background(), attrs)
	if err != nil {
		return nil, err
	}
	if signer, ok := key.(crypto.Signer); ok {
		return signer, nil
	}
	return nil, errors.New("key does not implement crypto.Signer")
}

func (m *mockKeyStore) Decrypter(_ context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	key, err := m.GetKey(context.Background(), attrs)
	if err != nil {
		return nil, err
	}
	if decrypter, ok := key.(crypto.Decrypter); ok {
		return decrypter, nil
	}
	return nil, errors.New("key does not implement crypto.Decrypter")
}

func (m *mockKeyStore) SaveCert(_ context.Context, keyID string, cert *x509.Certificate) error {
	m.certs[keyID] = cert
	return nil
}

func (m *mockKeyStore) GetCert(_ context.Context, keyID string) (*x509.Certificate, error) {
	cert, ok := m.certs[keyID]
	if !ok {
		return nil, errors.New("certificate not found")
	}
	return cert, nil
}

func (m *mockKeyStore) DeleteCert(_ context.Context, keyID string) error {
	if _, ok := m.certs[keyID]; !ok {
		return errors.New("certificate not found")
	}
	delete(m.certs, keyID)
	return nil
}

func (m *mockKeyStore) SaveCertChain(_ context.Context, keyID string, chain []*x509.Certificate) error {
	return errors.New("not implemented")
}

func (m *mockKeyStore) GetCertChain(_ context.Context, keyID string) ([]*x509.Certificate, error) {
	if chain, ok := m.certChain[keyID]; ok {
		return chain, nil
	}
	return nil, errors.New("not implemented")
}

func (m *mockKeyStore) ListCerts(_ context.Context) ([]string, error) {
	if m.listCertsErr != nil {
		return nil, m.listCertsErr
	}
	certIDs := make([]string, 0, len(m.certs))
	for id := range m.certs {
		certIDs = append(certIDs, id)
	}
	return certIDs, nil
}

func (m *mockKeyStore) CertExists(_ context.Context, keyID string) (bool, error) {
	_, ok := m.certs[keyID]
	return ok, nil
}

func (m *mockKeyStore) GetTLSCertificate(_ context.Context, keyID string, attrs *types.KeyAttributes) (tls.Certificate, error) {
	return tls.Certificate{}, errors.New("not implemented")
}

func (m *mockKeyStore) GetKeyByID(_ context.Context, keyID string) (crypto.PrivateKey, error) {
	attrs, err := ParseKeyIDToAttributes(keyID)
	if err != nil {
		return nil, err
	}
	return m.GetKey(context.Background(), attrs)
}

func (m *mockKeyStore) GetSignerByID(_ context.Context, keyID string) (crypto.Signer, error) {
	attrs, err := ParseKeyIDToAttributes(keyID)
	if err != nil {
		return nil, err
	}
	return m.Signer(context.Background(), attrs)
}

func (m *mockKeyStore) GetDecrypterByID(_ context.Context, keyID string) (crypto.Decrypter, error) {
	attrs, err := ParseKeyIDToAttributes(keyID)
	if err != nil {
		return nil, err
	}
	return m.Decrypter(context.Background(), attrs)
}

func (m *mockKeyStore) KeyProvider() types.KeyProvider {
	return m.backend
}

func (m *mockKeyStore) CertStorage() certstore.CertificateStorageAdapter {
	return nil
}

func (m *mockKeyStore) SignerStore() store.SignerStorer {
	return nil
}

func (m *mockKeyStore) Close() error {
	return m.closeError
}

// Type reports StoreSoftware unless storeType is set, so BackendFor
// resolution tests can register a mockKeyStore under a non-keyword name and
// still pin what kind of backend it claims to be.
func (m *mockKeyStore) Type() types.StoreType {
	if m.storeType != "" {
		return m.storeType
	}
	return types.StoreSoftware
}

func (m *mockKeyStore) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	if m.backend == nil {
		return nil, errors.New("no backend configured")
	}
	sealer, ok := m.backend.(types.Sealer)
	if !ok {
		return nil, errors.New("backend does not implement Sealer")
	}
	return sealer.Seal(ctx, data, opts)
}

func (m *mockKeyStore) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	if m.backend == nil {
		return nil, errors.New("no backend configured")
	}
	sealer, ok := m.backend.(types.Sealer)
	if !ok {
		return nil, errors.New("backend does not implement Sealer")
	}
	return sealer.Unseal(ctx, sealed, opts)
}

func (m *mockKeyStore) CanSeal() bool {
	if m.backend == nil {
		return false
	}
	sealer, ok := m.backend.(types.Sealer)
	if !ok {
		return false
	}
	return sealer.CanSeal()
}

// Test helpers

func setupService(t *testing.T) (*mockKeyStore, *mockKeyStore) {
	t.Helper()
	Reset() // Ensure clean state

	software := newMockKeyStore("software")
	pkcs11 := newMockKeyStore("pkcs11")

	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": software,
			"pkcs11":   pkcs11,
		},
		DefaultBackend: "software",
	}

	err := Initialize(config)
	require.NoError(t, err)

	return software, pkcs11
}

func createTestCert(t *testing.T, cn string, key crypto.Signer) *x509.Certificate {
	t.Helper()

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject: pkix.Name{
			CommonName: cn,
		},
		NotBefore:             time.Now(),
		NotAfter:              time.Now().Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	require.NoError(t, err)

	cert, err := x509.ParseCertificate(certDER)
	require.NoError(t, err)

	return cert
}

// Test Initialize

func TestInitialize_Success(t *testing.T) {
	Reset()

	software := newMockKeyStore("software")
	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": software,
		},
		DefaultBackend: "software",
	}

	err := Initialize(config)
	assert.NoError(t, err)
	assert.True(t, IsInitialized())
}

func TestInitialize_NilConfig(t *testing.T) {
	Reset()

	err := Initialize(nil)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNilConfig))
}

func TestInitialize_EmptyBackends(t *testing.T) {
	Reset()

	config := &ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]Backend{},
		DefaultBackend: "software",
	}

	err := Initialize(config)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrNoBackendsConfigured))
}

func TestInitialize_InvalidDefaultBackend(t *testing.T) {
	Reset()

	software := newMockKeyStore("software")
	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": software,
		},
		DefaultBackend: "nonexistent",
	}

	err := Initialize(config)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrDefaultBackendNotFound))
	assert.Contains(t, err.Error(), "nonexistent")
}

func TestInitialize_DefaultToFirstBackend(t *testing.T) {
	Reset()

	software := newMockKeyStore("software")
	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": software,
		},
		// No default specified
	}

	err := Initialize(config)
	assert.NoError(t, err)

	// Should default to first available backend
	defaultKS, err := DefaultBackend()
	assert.NoError(t, err)
	assert.NotNil(t, defaultKS)
}

// TestInitialize_DefaultBackendPrefersSoftware pins the fallback rule applied
// when no default is configured: the software backend, chosen the same way on
// every construction. Ranging the backend map to take "the first" entry read
// Go's randomized iteration order, so the same configuration resolved to a
// different store on each start.
func TestInitialize_DefaultBackendPrefersSoftware(t *testing.T) {
	t.Cleanup(func() { Reset() })

	const restarts = 200
	names := []string{"aws-kms", "pkcs11", "software", "tpm2"}

	for i := 0; i < restarts; i++ {
		Reset()

		backends := make(map[string]Backend, len(names))
		for _, name := range names {
			backends[name] = newMockKeyStore(name)
		}

		require.NoError(t, Initialize(&ServiceConfig{KeyUseAudit: audittest.Discard{}, Backends: backends}))
		require.Equal(t, "software", service.DefaultBackendName(),
			"restart %d resolved a different default backend", i)
	}
}

// TestInitialize_DefaultBackendFallsBackToFirstNameSorted covers the same
// fallback with no software backend present: the alphabetically first name,
// and the same one on every construction.
func TestInitialize_DefaultBackendFallsBackToFirstNameSorted(t *testing.T) {
	t.Cleanup(func() { Reset() })

	const restarts = 200
	names := []string{"tpm2", "pkcs11", "azure-keyvault", "aws-kms"}

	for i := 0; i < restarts; i++ {
		Reset()

		backends := make(map[string]Backend, len(names))
		for _, name := range names {
			backends[name] = newMockKeyStore(name)
		}

		require.NoError(t, Initialize(&ServiceConfig{KeyUseAudit: audittest.Discard{}, Backends: backends}))
		require.Equal(t, "aws-kms", service.DefaultBackendName(),
			"restart %d resolved a different default backend", i)
	}
}

// TestInitialize_ConfiguredDefaultBackendWins ensures the fallback rule never
// overrides a default the caller named, even when the preferred software
// backend is also loaded.
func TestInitialize_ConfiguredDefaultBackendWins(t *testing.T) {
	t.Cleanup(func() { Reset() })
	Reset()

	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"aws-kms":  newMockKeyStore("aws-kms"),
			"software": newMockKeyStore("software"),
			"tpm2":     newMockKeyStore("tpm2"),
		},
		DefaultBackend: "tpm2",
	}

	require.NoError(t, Initialize(config))
	assert.Equal(t, "tpm2", service.DefaultBackendName())
}

// TestInitialize_MissingConfiguredDefaultFailsClosed ensures a named default
// that was not loaded is reported rather than silently replaced by another
// store, even when other backends are available to fall back to.
func TestInitialize_MissingConfiguredDefaultFailsClosed(t *testing.T) {
	t.Cleanup(func() { Reset() })
	Reset()

	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"aws-kms":  newMockKeyStore("aws-kms"),
			"software": newMockKeyStore("software"),
		},
		DefaultBackend: "tpm2",
	}

	err := Initialize(config)
	require.Error(t, err)
	assert.True(t, errors.Is(err, ErrDefaultBackendNotFound))
	assert.Contains(t, err.Error(), "tpm2")
}

func TestInitialize_OnlyOnce(t *testing.T) {
	Reset()

	software := newMockKeyStore("software")
	config1 := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": software,
		},
		DefaultBackend: "software",
	}

	err := Initialize(config1)
	assert.NoError(t, err)

	// Second initialization should succeed (idempotent)
	pkcs11 := newMockKeyStore("pkcs11")
	config2 := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"pkcs11": pkcs11,
		},
		DefaultBackend: "pkcs11",
	}

	err = Initialize(config2)
	assert.NoError(t, err)

	// Should still have original backends
	backends := Backends()
	assert.Contains(t, backends, "software")
	assert.NotContains(t, backends, "pkcs11")
}

// Test GetBackend

func TestGetBackend_Success(t *testing.T) {
	software, _ := setupService(t)

	ks, err := GetBackend("software")
	assert.NoError(t, err)
	assert.Equal(t, software, ks)
}

func TestGetBackend_NotFound(t *testing.T) {
	setupService(t)

	_, err := GetBackend("nonexistent")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

func TestGetBackend_NotInitialized(t *testing.T) {
	Reset()

	_, err := GetBackend("software")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrNotInitialized)
}

// Test DefaultBackend

func TestDefaultBackend_Success(t *testing.T) {
	software, _ := setupService(t)

	ks, err := DefaultBackend()
	assert.NoError(t, err)
	assert.Equal(t, software, ks)
}

func TestDefaultBackend_NotInitialized(t *testing.T) {
	Reset()

	_, err := DefaultBackend()
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrNotInitialized)
}

// Test Backends

func TestBackends_Success(t *testing.T) {
	setupService(t)

	backends := Backends()
	assert.Len(t, backends, 2)
	assert.Contains(t, backends, "software")
	assert.Contains(t, backends, "pkcs11")
}

func TestBackends_NotInitialized(t *testing.T) {
	Reset()

	backends := Backends()
	assert.Empty(t, backends)
}

// Test KeyProviders

func TestKeyProviders_Success(t *testing.T) {
	Reset()
	t.Cleanup(func() { Reset() })

	mockProvider := newMockKeyStore("pkcs8")
	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": newMockKeyStore("software"),
		},
		KeyProviders: map[string]Backend{
			"pkcs8":     mockProvider,
			"symmetric": newMockKeyStore("symmetric"),
		},
		DefaultBackend: "software",
	}
	err := Initialize(config)
	require.NoError(t, err)

	providers := KeyProviders()
	assert.Len(t, providers, 2)
	assert.Contains(t, providers, "pkcs8")
	assert.Contains(t, providers, "symmetric")

	// Backends should NOT contain key providers
	backends := Backends()
	assert.NotContains(t, backends, "pkcs8")
	assert.NotContains(t, backends, "symmetric")
	assert.Contains(t, backends, "software")
}

func TestKeyProviders_NotInitialized(t *testing.T) {
	Reset()

	providers := KeyProviders()
	assert.Empty(t, providers)
}

func TestKeyProviders_NilMap(t *testing.T) {
	Reset()
	t.Cleanup(func() { Reset() })

	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": newMockKeyStore("software"),
		},
		DefaultBackend: "software",
	}
	err := Initialize(config)
	require.NoError(t, err)

	providers := KeyProviders()
	assert.Empty(t, providers)
}

func TestGetKeyProvider_Success(t *testing.T) {
	Reset()
	t.Cleanup(func() { Reset() })

	mockProvider := newMockKeyStore("pkcs8")
	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": newMockKeyStore("software"),
		},
		KeyProviders: map[string]Backend{
			"pkcs8": mockProvider,
		},
		DefaultBackend: "software",
	}
	err := Initialize(config)
	require.NoError(t, err)

	kp, err := GetKeyProvider("pkcs8")
	require.NoError(t, err)
	assert.NotNil(t, kp)
}

func TestGetKeyProvider_NotFound(t *testing.T) {
	Reset()
	t.Cleanup(func() { Reset() })

	config := &ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": newMockKeyStore("software"),
		},
		DefaultBackend: "software",
	}
	err := Initialize(config)
	require.NoError(t, err)

	_, err = GetKeyProvider("nonexistent")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrKeyProviderNotFound)
}

func TestGetKeyProvider_NotInitialized(t *testing.T) {
	Reset()

	_, err := GetKeyProvider("pkcs8")
	assert.ErrorIs(t, err, ErrNotInitialized)
}

// Test KeyByID

func TestKeyByID_WithBackendPrefix(t *testing.T) {
	software, _ := setupService(t)

	// Generate a key in software
	attrs := &types.KeyAttributes{CN: "test-key"}
	expectedKey, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Retrieve using 4-part format: backend:::keyname
	key, err := KeyByID(context.Background(), "software:::test-key")
	assert.NoError(t, err)
	assert.Equal(t, expectedKey, key)
}

func TestKeyByID_WithoutBackendPrefix(t *testing.T) {
	software, _ := setupService(t)

	// Generate a key in default backend
	attrs := &types.KeyAttributes{CN: "test-key"}
	expectedKey, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Retrieve using shorthand (just keyname, uses default backend)
	key, err := KeyByID(context.Background(), "test-key")
	assert.NoError(t, err)
	assert.Equal(t, expectedKey, key)
}

func TestKeyByID_InvalidBackend(t *testing.T) {
	setupService(t)

	// Use 4-part format with invalid backend
	_, err := KeyByID(context.Background(), "nonexistent:::test-key")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidBackendType)
}

func TestKeyByID_KeyNotFound(t *testing.T) {
	setupService(t)

	// Use 4-part format
	_, err := KeyByID(context.Background(), "software:::nonexistent-key")
	assert.Error(t, err)
}

func TestKeyByID_NotInitialized(t *testing.T) {
	Reset()

	_, err := KeyByID(context.Background(), "test-key")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrNotInitialized)
}

// Test Signer

func TestSigner_Success(t *testing.T) {
	software, _ := setupService(t)

	attrs := &types.KeyAttributes{CN: "test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	signer, err := SignerByID(context.Background(), "software:::test-key")
	assert.NoError(t, err)
	assert.NotNil(t, signer)
}

// Test Decrypter

func TestDecrypter_Success(t *testing.T) {
	software, _ := setupService(t)

	attrs := &types.KeyAttributes{CN: "test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	decrypter, err := DecrypterByID(context.Background(), "software:::test-key")
	assert.NoError(t, err)
	assert.NotNil(t, decrypter)
}

// Test DeleteKey

func TestDeleteKey_WithBackendPrefix(t *testing.T) {
	software, _ := setupService(t)

	attrs := &types.KeyAttributes{CN: "test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	err = DeleteKeyByID(context.Background(), "software:::test-key")
	assert.NoError(t, err)

	// Verify key is deleted
	_, err = software.GetKey(context.Background(), attrs)
	assert.Error(t, err)
}

func TestDeleteKey_WithoutBackendPrefix(t *testing.T) {
	software, _ := setupService(t)

	attrs := &types.KeyAttributes{CN: "test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	err = DeleteKeyByID(context.Background(), "test-key")
	assert.NoError(t, err)

	// Verify key is deleted
	_, err = software.GetKey(context.Background(), attrs)
	assert.Error(t, err)
}

// Test ListKeys

func TestListKeys_AllBackends(t *testing.T) {
	software, pkcs11 := setupService(t)

	// Create keys in both backends
	_, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "key1"})
	require.NoError(t, err)
	_, err = pkcs11.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "key2"})
	require.NoError(t, err)

	keys, err := ListKeys(context.Background())
	assert.NoError(t, err)
	assert.Len(t, keys, 2)
}

func TestListKeys_SpecificBackend(t *testing.T) {
	software, pkcs11 := setupService(t)

	// Create keys in both backends
	_, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "key1"})
	require.NoError(t, err)
	_, err = pkcs11.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "key2"})
	require.NoError(t, err)

	keys, err := ListKeys(context.Background(), "software")
	assert.NoError(t, err)
	assert.Len(t, keys, 1)
	assert.Equal(t, "key1", keys[0].CN)
}

func TestListKeys_NonexistentBackend(t *testing.T) {
	setupService(t)

	_, err := ListKeys(context.Background(), "nonexistent")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

func TestListKeys_ContinueOnError(t *testing.T) {
	software, pkcs11 := setupService(t)

	// Make software return an error
	software.listKeysErr = errors.New("backend error")

	// Create a key in pkcs11
	_, err := pkcs11.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "key2"})
	require.NoError(t, err)

	// Should still return keys from pkcs11
	keys, err := ListKeys(context.Background())
	assert.NoError(t, err)
	assert.Len(t, keys, 1)
	assert.Equal(t, "key2", keys[0].CN)
}

// Test SaveCertificate and Certificate

func TestSaveCertificate_Success(t *testing.T) {
	software, _ := setupService(t)

	// Generate a key and create a cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "test-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "test-key", key.(crypto.Signer))

	err = SaveCertificateByID(context.Background(), "test-key", cert)
	assert.NoError(t, err)

	// Verify cert was saved
	retrievedCert, err := software.GetCert(context.Background(), "test-key")
	assert.NoError(t, err)
	assert.Equal(t, cert, retrievedCert)
}

func TestCertificate_Success(t *testing.T) {
	software, _ := setupService(t)

	// Generate a key and create a cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "test-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "test-key", key.(crypto.Signer))

	err = software.SaveCert(context.Background(), "test-key", cert)
	require.NoError(t, err)

	// Retrieve via service
	retrievedCert, err := CertificateByID(context.Background(), "test-key")
	assert.NoError(t, err)
	assert.Equal(t, cert, retrievedCert)
}

// Test DeleteCertificate

func TestDeleteCertificate_WithBackendPrefix(t *testing.T) {
	software, _ := setupService(t)

	// Generate a key and create a cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "test-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "test-key", key.(crypto.Signer))

	// Save and delete using consistent key ID format
	err = SaveCertificateByID(context.Background(), "software:::test-key", cert)
	require.NoError(t, err)

	err = DeleteCertificateByID(context.Background(), "software:::test-key")
	assert.NoError(t, err)

	// Verify cert is deleted - use same key ID format
	_, err = CertificateByID(context.Background(), "software:::test-key")
	assert.Error(t, err)
}

func TestDeleteCertificate_WithoutBackendPrefix(t *testing.T) {
	software, _ := setupService(t)

	// Generate a key and create a cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "test-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "test-key", key.(crypto.Signer))

	err = software.SaveCert(context.Background(), "test-key", cert)
	require.NoError(t, err)

	err = DeleteCertificateByID(context.Background(), "test-key")
	assert.NoError(t, err)

	// Verify cert is deleted
	_, err = software.GetCert(context.Background(), "test-key")
	assert.Error(t, err)
}

// Test ListCertificates

func TestListCertificates_AllBackends(t *testing.T) {
	software, pkcs11 := setupService(t)

	// Create certs in both backends
	key1, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "cert1"})
	require.NoError(t, err)
	cert1 := createTestCert(t, "cert1", key1.(crypto.Signer))
	err = software.SaveCert(context.Background(), "cert1", cert1)
	require.NoError(t, err)

	key2, err := pkcs11.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "cert2"})
	require.NoError(t, err)
	cert2 := createTestCert(t, "cert2", key2.(crypto.Signer))
	err = pkcs11.SaveCert(context.Background(), "cert2", cert2)
	require.NoError(t, err)

	certs, err := ListCertificates(context.Background())
	assert.NoError(t, err)
	assert.Len(t, certs, 2)
	assert.Contains(t, certs, "cert1")
	assert.Contains(t, certs, "cert2")
}

func TestListCertificates_SpecificBackend(t *testing.T) {
	software, pkcs11 := setupService(t)

	// Create certs in both backends
	key1, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "cert1"})
	require.NoError(t, err)
	cert1 := createTestCert(t, "cert1", key1.(crypto.Signer))
	err = software.SaveCert(context.Background(), "cert1", cert1)
	require.NoError(t, err)

	key2, err := pkcs11.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "cert2"})
	require.NoError(t, err)
	cert2 := createTestCert(t, "cert2", key2.(crypto.Signer))
	err = pkcs11.SaveCert(context.Background(), "cert2", cert2)
	require.NoError(t, err)

	certs, err := ListCertificates(context.Background(), "software")
	assert.NoError(t, err)
	assert.Len(t, certs, 1)
	assert.Contains(t, certs, "cert1")
}

func TestListCertificates_NonexistentBackend(t *testing.T) {
	setupService(t)

	_, err := ListCertificates(context.Background(), "nonexistent")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

func TestListCertificates_NotInitialized(t *testing.T) {
	Reset()

	_, err := ListCertificates(context.Background())
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrNotInitialized)
}

// Test Close

func TestClose_Success(t *testing.T) {
	setupService(t)

	err := Close()
	assert.NoError(t, err)

	// Note: Close() doesn't reset the service, so it's still considered initialized
	// Reset() is used for testing to completely clear the service
}

func TestClose_PropagatesErrors(t *testing.T) {
	software, _ := setupService(t)

	// Make software return an error on close
	software.closeError = errors.New("close error")

	err := Close()
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "failed to close")
	assert.Contains(t, err.Error(), "software")
}

func TestClose_NotInitialized(t *testing.T) {
	Reset()

	err := Close()
	// Close() returns nil when not initialized
	assert.NoError(t, err)
}

// Test Reset

func TestReset_Success(t *testing.T) {
	setupService(t)

	assert.True(t, IsInitialized())
	Reset()
	assert.False(t, IsInitialized())
}

// Test IsInitialized

func TestIsInitialized_BeforeInit(t *testing.T) {
	Reset()
	assert.False(t, IsInitialized())
}

func TestIsInitialized_AfterInit(t *testing.T) {
	setupService(t)
	assert.True(t, IsInitialized())
}

// Test concurrent access

func TestConcurrentAccess(t *testing.T) {
	setupService(t)

	done := make(chan bool)
	for i := 0; i < 10; i++ {
		go func(id int) {
			backends := Backends()
			assert.Len(t, backends, 2)
			done <- true
		}(i)
	}

	for i := 0; i < 10; i++ {
		<-done
	}
}

// Test concurrent access

// mockSealerBackend is a mock backend that implements both Backend and Sealer interfaces
type mockSealerBackend struct {
	backendType types.BackendType
	canSeal     bool
	sealedData  map[string][]byte // Stores sealed data by key
}

func newMockSealerBackend(backendType types.BackendType) *mockSealerBackend {
	return &mockSealerBackend{
		backendType: backendType,
		canSeal:     true,
		sealedData:  make(map[string][]byte),
	}
}

// Backend interface implementation
func (m *mockSealerBackend) Type() types.BackendType { return m.backendType }
func (m *mockSealerBackend) Capabilities() types.Capabilities {
	return types.Capabilities{}
}
func (m *mockSealerBackend) GenerateKey(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, errors.New("not implemented")
}
func (m *mockSealerBackend) GetKey(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, errors.New("not implemented")
}
func (m *mockSealerBackend) DeleteKey(_ context.Context, attrs *types.KeyAttributes) error {
	return nil
}
func (m *mockSealerBackend) ListKeys(_ context.Context) ([]*types.KeyAttributes, error) {
	return nil, nil
}
func (m *mockSealerBackend) RotateKey(_ context.Context, attrs *types.KeyAttributes) error {
	return errors.New("not implemented")
}
func (m *mockSealerBackend) Signer(_ context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	return nil, errors.New("not implemented")
}
func (m *mockSealerBackend) Decrypter(_ context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	return nil, errors.New("not implemented")
}
func (m *mockSealerBackend) Close() error { return nil }

// Sealer interface implementation
func (m *mockSealerBackend) CanSeal() bool { return m.canSeal }

func (m *mockSealerBackend) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	if !m.canSeal {
		return nil, errors.New("sealing disabled")
	}

	keyID := "default"
	if opts != nil && opts.KeyAttributes != nil {
		keyID = opts.KeyAttributes.ID()
	}

	// Store the data
	m.sealedData[keyID] = data

	return &types.SealedData{
		Backend:    m.backendType,
		Ciphertext: []byte("mock-encrypted-" + string(data)),
		KeyID:      keyID,
		Metadata:   make(map[string][]byte),
	}, nil
}

func (m *mockSealerBackend) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	if !m.canSeal {
		return nil, errors.New("unsealing disabled")
	}

	if sealed.Backend != m.backendType {
		return nil, errors.New("backend mismatch")
	}

	keyID := "default"
	if opts != nil && opts.KeyAttributes != nil {
		keyID = opts.KeyAttributes.ID()
	}

	data, ok := m.sealedData[keyID]
	if !ok {
		return nil, errors.New("sealed data not found")
	}

	return data, nil
}

// Helper to create a mockKeyStore with a sealer backend
func newMockKeyStoreWithSealer(name string, backendType types.BackendType) *mockKeyStore {
	ms := newMockKeyStore(name)
	ms.backend = newMockSealerBackend(backendType)
	return ms
}

// setupSealerService creates a service with sealer-enabled backends
func setupSealerService(t *testing.T) (*mockKeyStore, *mockKeyStore) {
	t.Helper()
	Reset()

	software := newMockKeyStoreWithSealer("software", types.BackendTypeSoftware)
	pkcs11 := newMockKeyStoreWithSealer("pkcs11", types.BackendTypePKCS11)
	// A keyed seal resolves its key as XKMSService.Seal does, so both
	// backends hold the key the tests seal under.
	for _, ks := range []*mockKeyStore{software, pkcs11} {
		ks.keys["test-key"] = nil
	}

	err := Initialize(&ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": software,
			"pkcs11":   pkcs11,
		},
		DefaultBackend: "software",
	})
	require.NoError(t, err)

	t.Cleanup(func() {
		Reset()
	})

	return software, pkcs11
}

// Test Seal

func TestSeal_Success(t *testing.T) {
	setupSealerService(t)

	ctx := context.Background()
	data := []byte("secret data")
	opts := &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "test-key"},
	}

	sealed, err := Seal(ctx, data, opts)
	assert.NoError(t, err)
	assert.NotNil(t, sealed)
	assert.Equal(t, types.BackendTypeSoftware, sealed.Backend)
}

func TestSeal_NotInitialized(t *testing.T) {
	Reset()

	ctx := context.Background()
	_, err := Seal(ctx, []byte("data"), nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrNotInitialized)
}

// Test SealWithBackend

func TestSealWithBackend_Success(t *testing.T) {
	setupSealerService(t)

	ctx := context.Background()
	data := []byte("secret data")
	opts := &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "test-key"},
	}

	sealed, err := SealWithBackend(ctx, "pkcs11", data, opts)
	assert.NoError(t, err)
	assert.NotNil(t, sealed)
	assert.Equal(t, types.BackendTypePKCS11, sealed.Backend)
}

func TestSealWithBackend_InvalidBackend(t *testing.T) {
	setupSealerService(t)

	ctx := context.Background()
	_, err := SealWithBackend(ctx, "nonexistent", []byte("data"), nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

// Test Unseal

func TestUnseal_Success(t *testing.T) {
	setupSealerService(t)

	ctx := context.Background()
	originalData := []byte("secret data")
	opts := &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "test-key"},
	}

	// First seal
	sealed, err := Seal(ctx, originalData, opts)
	require.NoError(t, err)

	// Then unseal
	unsealOpts := &types.UnsealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "test-key"},
	}
	plaintext, err := Unseal(ctx, sealed, unsealOpts)
	assert.NoError(t, err)
	assert.Equal(t, originalData, plaintext)
}

func TestUnseal_NilSealedData(t *testing.T) {
	setupSealerService(t)

	ctx := context.Background()
	_, err := Unseal(ctx, nil, nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrInvalidSealedData)
}

func TestUnseal_BackendNotFound(t *testing.T) {
	setupSealerService(t)

	ctx := context.Background()
	sealed := &types.SealedData{
		Backend:    types.BackendTypeTPM2, // Not registered in our service
		Ciphertext: []byte("encrypted"),
	}

	_, err := Unseal(ctx, sealed, nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

// Test UnsealWithBackend

func TestUnsealWithBackend_Success(t *testing.T) {
	setupSealerService(t)

	ctx := context.Background()
	originalData := []byte("secret data")
	opts := &types.SealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "test-key"},
	}

	// Seal with pkcs11
	sealed, err := SealWithBackend(ctx, "pkcs11", originalData, opts)
	require.NoError(t, err)

	// Unseal with pkcs11
	unsealOpts := &types.UnsealOptions{
		KeyAttributes: &types.KeyAttributes{CN: "test-key"},
	}
	plaintext, err := UnsealWithBackend(ctx, "pkcs11", sealed, unsealOpts)
	assert.NoError(t, err)
	assert.Equal(t, originalData, plaintext)
}

func TestUnsealWithBackend_InvalidBackend(t *testing.T) {
	setupSealerService(t)

	ctx := context.Background()
	sealed := &types.SealedData{
		Backend:    types.BackendTypeSoftware,
		Ciphertext: []byte("encrypted"),
	}

	_, err := UnsealWithBackend(ctx, "nonexistent", sealed, nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

// Test CanSeal

func TestCanSeal_WithSealerBackend(t *testing.T) {
	setupSealerService(t)

	// Default backend should support sealing
	assert.True(t, CanSeal())
}

func TestCanSeal_WithSpecificBackend(t *testing.T) {
	setupSealerService(t)

	assert.True(t, CanSeal("software"))
	assert.True(t, CanSeal("pkcs11"))
}

func TestCanSeal_InvalidBackend(t *testing.T) {
	setupSealerService(t)

	assert.False(t, CanSeal("nonexistent"))
}

func TestCanSeal_NotInitialized(t *testing.T) {
	Reset()

	assert.False(t, CanSeal())
}

// ========================================================================
// Extended Mock Implementation
// ========================================================================

// mockExtendedBackend implements Backend, SymmetricBackend, and ImportExportBackend
type mockExtendedBackend struct {
	backendType  types.BackendType
	capabilities types.Capabilities
	keys         map[string]crypto.PrivateKey
	symKeys      map[string]*mockSymmetricKey
}

func newMockExtendedBackend(backendType types.BackendType) *mockExtendedBackend {
	return &mockExtendedBackend{
		backendType: backendType,
		capabilities: types.Capabilities{
			Keys:                true,
			HardwareBacked:      backendType == types.BackendTypePKCS11 || backendType == types.BackendTypeTPM2,
			Signing:             true,
			Decryption:          true,
			SymmetricEncryption: true,
		},
		keys:    make(map[string]crypto.PrivateKey),
		symKeys: make(map[string]*mockSymmetricKey),
	}
}

// Backend interface
func (m *mockExtendedBackend) Type() types.BackendType          { return m.backendType }
func (m *mockExtendedBackend) Capabilities() types.Capabilities { return m.capabilities }
func (m *mockExtendedBackend) GenerateKey(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, errors.New("use GenerateRSA or GenerateECDSA")
}
func (m *mockExtendedBackend) GetKey(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, ok := m.keys[attrs.CN]
	if !ok {
		return nil, backend.ErrKeyNotFound
	}
	return key, nil
}
func (m *mockExtendedBackend) DeleteKey(_ context.Context, attrs *types.KeyAttributes) error {
	if _, ok := m.keys[attrs.CN]; !ok {
		return backend.ErrKeyNotFound
	}
	delete(m.keys, attrs.CN)
	return nil
}
func (m *mockExtendedBackend) ListKeys(_ context.Context) ([]*types.KeyAttributes, error) {
	attrs := make([]*types.KeyAttributes, 0, len(m.keys)+len(m.symKeys))
	for cn := range m.keys {
		attrs = append(attrs, &types.KeyAttributes{CN: cn})
	}
	// Also include symmetric keys
	for cn := range m.symKeys {
		attrs = append(attrs, &types.KeyAttributes{CN: cn})
	}
	return attrs, nil
}
func (m *mockExtendedBackend) RotateKey(_ context.Context, attrs *types.KeyAttributes) error {
	return errors.New("not implemented")
}
func (m *mockExtendedBackend) Signer(_ context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	key, ok := m.keys[attrs.CN]
	if !ok {
		return nil, backend.ErrKeyNotFound
	}
	if signer, ok := key.(crypto.Signer); ok {
		return signer, nil
	}
	return nil, errors.New("key does not implement crypto.Signer")
}
func (m *mockExtendedBackend) Decrypter(_ context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	key, ok := m.keys[attrs.CN]
	if !ok {
		return nil, backend.ErrKeyNotFound
	}
	if decrypter, ok := key.(crypto.Decrypter); ok {
		return decrypter, nil
	}
	return nil, errors.New("key does not implement crypto.Decrypter")
}
func (m *mockExtendedBackend) Close() error { return nil }

// Key generation helpers
func (m *mockExtendedBackend) generateRSA(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return nil, err
	}
	m.keys[attrs.CN] = key
	return key, nil
}

func (m *mockExtendedBackend) generateECDSA(attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	m.keys[attrs.CN] = key
	return key, nil
}

// SymmetricBackend interface
func (m *mockExtendedBackend) GenerateSymmetricKey(_ context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	key := &mockSymmetricKey{
		id:        attrs.CN,
		algorithm: attrs.KeyAlgorithm,
		keyData:   make([]byte, 32), // AES-256
	}
	_, err := rand.Read(key.keyData)
	if err != nil {
		return nil, err
	}
	m.symKeys[attrs.CN] = key
	return key, nil
}

func (m *mockExtendedBackend) GetSymmetricKey(_ context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	key, ok := m.symKeys[attrs.CN]
	if !ok {
		return nil, backend.ErrKeyNotFound
	}
	return key, nil
}

func (m *mockExtendedBackend) SymmetricEncrypter(_ context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	key, ok := m.symKeys[attrs.CN]
	if !ok {
		return nil, backend.ErrKeyNotFound
	}
	return &mockSymmetricEncrypter{key: key}, nil
}

// ImportExportBackend interface
func (m *mockExtendedBackend) GetImportParameters(_ context.Context, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.ImportParameters, error) {
	// Generate a wrapping key for import
	wrappingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	return &backend.ImportParameters{
		WrappingPublicKey: &wrappingKey.PublicKey,
		ImportToken:       []byte("mock-import-token"),
		Algorithm:         algorithm,
	}, nil
}

func (m *mockExtendedBackend) WrapKey(_ context.Context, keyMaterial []byte, params *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	// Simple mock wrapping - just return the key material with a prefix
	return &backend.WrappedKeyMaterial{
		WrappedKey:  append([]byte("wrapped:"), keyMaterial...),
		Algorithm:   params.Algorithm,
		ImportToken: params.ImportToken,
	}, nil
}

func (m *mockExtendedBackend) UnwrapKey(_ context.Context, wrapped *backend.WrappedKeyMaterial, params *backend.ImportParameters) ([]byte, error) {
	// Simple mock unwrapping - just remove the prefix
	if len(wrapped.WrappedKey) > 8 {
		return wrapped.WrappedKey[8:], nil
	}
	return nil, errors.New("invalid wrapped key")
}

func (m *mockExtendedBackend) ImportKey(_ context.Context, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
	// Mock import - mark key as imported
	m.keys[attrs.CN] = &mockImportedKey{id: attrs.CN}
	return nil
}

func (m *mockExtendedBackend) ExportKey(_ context.Context, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.WrappedKeyMaterial, error) {
	_, ok := m.keys[attrs.CN]
	if !ok {
		return nil, backend.ErrKeyNotFound
	}
	return &backend.WrappedKeyMaterial{
		WrappedKey: []byte("wrapped:" + attrs.CN),
		Algorithm:  algorithm,
	}, nil
}

func (m *mockExtendedBackend) ExportKeyTo(_ context.Context, attrs *types.KeyAttributes, dstParams *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	_, ok := m.keys[attrs.CN]
	if !ok {
		return nil, backend.ErrKeyNotFound
	}
	if dstParams == nil {
		return nil, errors.New("destination import parameters cannot be nil")
	}
	return &backend.WrappedKeyMaterial{
		WrappedKey:  []byte("wrapped:" + attrs.CN),
		Algorithm:   dstParams.Algorithm,
		ImportToken: dstParams.ImportToken,
	}, nil
}

func (m *mockExtendedBackend) ExportKeyMaterial(_ context.Context, attrs *types.KeyAttributes) ([]byte, error) {
	// Return mock key material for symmetric keys
	key, ok := m.symKeys[attrs.CN]
	if !ok {
		return nil, backend.ErrKeyNotFound
	}
	return key.keyData, nil
}

// mockImportedKey is a placeholder for imported keys
type mockImportedKey struct {
	id string
}

func (m *mockImportedKey) Public() crypto.PublicKey { return nil }

// mockSymmetricKey implements types.SymmetricKey
type mockSymmetricKey struct {
	id        string
	algorithm x509.PublicKeyAlgorithm
	keyData   []byte
}

func (m *mockSymmetricKey) Algorithm() string    { return "AES-256-GCM" }
func (m *mockSymmetricKey) KeySize() int         { return len(m.keyData) * 8 }
func (m *mockSymmetricKey) Raw() ([]byte, error) { return m.keyData, nil }

// mockSymmetricEncrypter implements types.SymmetricEncrypter
type mockSymmetricEncrypter struct {
	key *mockSymmetricKey
}

func (m *mockSymmetricEncrypter) Encrypt(plaintext []byte, opts *types.EncryptOptions) (*types.EncryptedData, error) {
	// Mock encryption - just XOR with first byte of key (for testing only!)
	ciphertext := make([]byte, len(plaintext))
	for i, b := range plaintext {
		ciphertext[i] = b ^ m.key.keyData[i%len(m.key.keyData)]
	}
	return &types.EncryptedData{
		Ciphertext: ciphertext,
		Nonce:      []byte("mock-nonce"),
		Algorithm:  "AES-256-GCM",
	}, nil
}

func (m *mockSymmetricEncrypter) Decrypt(encrypted *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	// Mock decryption - just XOR with first byte of key (reverse of encrypt)
	plaintext := make([]byte, len(encrypted.Ciphertext))
	for i, b := range encrypted.Ciphertext {
		plaintext[i] = b ^ m.key.keyData[i%len(m.key.keyData)]
	}
	return plaintext, nil
}

// mockExtendedKeyStore wraps mockExtendedBackend to implement Backend
type mockExtendedKeyStore struct {
	name           string
	backendImpl    *mockExtendedBackend
	certs          map[string]*x509.Certificate
	certChains     map[string][]*x509.Certificate
	tlsCerts       map[string]tls.Certificate
	rotateKeyError error

	// signerStore is a real, in-memory SignerStorer so Sign/Verify tests can
	// exercise BlobCN persistence and IntegrityCheck end to end, the same way
	// a real compositeBackend wires it (pkg/xkms/keystore.go New).
	signerStore store.SignerStorer
}

func newMockExtendedKeyStore(t *testing.T, name string, backendType types.BackendType) *mockExtendedKeyStore {
	t.Helper()
	return &mockExtendedKeyStore{
		name:        name,
		backendImpl: newMockExtendedBackend(backendType),
		certs:       make(map[string]*x509.Certificate),
		certChains:  make(map[string][]*x509.Certificate),
		tlsCerts:    make(map[string]tls.Certificate),
		signerStore: newTestSignerStore(t),
	}
}

// newTestSignerStore returns a signer store over a fresh in-memory storage,
// built the way New builds a compositeBackend's.
func newTestSignerStore(t *testing.T) *store.SignerStore {
	t.Helper()
	signers, err := newSignerStore(storage.New())
	require.NoError(t, err)
	return signers
}

// Backend interface implementation
func (m *mockExtendedKeyStore) GenerateRSA(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return m.backendImpl.generateRSA(attrs)
}

func (m *mockExtendedKeyStore) GenerateECDSA(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return m.backendImpl.generateECDSA(attrs)
}

func (m *mockExtendedKeyStore) GenerateEd25519(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, errors.New("not implemented")
}

func (m *mockExtendedKeyStore) GetKey(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return m.backendImpl.GetKey(context.Background(), attrs)
}

func (m *mockExtendedKeyStore) DeleteKey(_ context.Context, attrs *types.KeyAttributes) error {
	return m.backendImpl.DeleteKey(context.Background(), attrs)
}

func (m *mockExtendedKeyStore) ListKeys(_ context.Context) ([]*types.KeyAttributes, error) {
	return m.backendImpl.ListKeys(context.Background())
}

func (m *mockExtendedKeyStore) RotateKey(_ context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if m.rotateKeyError != nil {
		return nil, m.rotateKeyError
	}
	// Check if key exists first
	if _, ok := m.backendImpl.keys[attrs.CN]; !ok {
		return nil, backend.ErrKeyNotFound
	}
	// Delete old key and generate new one
	delete(m.backendImpl.keys, attrs.CN)
	return m.backendImpl.generateRSA(attrs)
}

func (m *mockExtendedKeyStore) Signer(_ context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	return m.backendImpl.Signer(context.Background(), attrs)
}

func (m *mockExtendedKeyStore) Decrypter(_ context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	return m.backendImpl.Decrypter(context.Background(), attrs)
}

func (m *mockExtendedKeyStore) SaveCert(_ context.Context, keyID string, cert *x509.Certificate) error {
	m.certs[keyID] = cert
	return nil
}

func (m *mockExtendedKeyStore) GetCert(_ context.Context, keyID string) (*x509.Certificate, error) {
	cert, ok := m.certs[keyID]
	if !ok {
		return nil, errors.New("certificate not found")
	}
	return cert, nil
}

func (m *mockExtendedKeyStore) DeleteCert(_ context.Context, keyID string) error {
	delete(m.certs, keyID)
	return nil
}

func (m *mockExtendedKeyStore) SaveCertChain(_ context.Context, keyID string, chain []*x509.Certificate) error {
	m.certChains[keyID] = chain
	return nil
}

func (m *mockExtendedKeyStore) GetCertChain(_ context.Context, keyID string) ([]*x509.Certificate, error) {
	chain, ok := m.certChains[keyID]
	if !ok {
		return nil, errors.New("certificate chain not found")
	}
	return chain, nil
}

func (m *mockExtendedKeyStore) ListCerts(_ context.Context) ([]string, error) {
	ids := make([]string, 0, len(m.certs))
	for id := range m.certs {
		ids = append(ids, id)
	}
	return ids, nil
}

func (m *mockExtendedKeyStore) CertExists(_ context.Context, keyID string) (bool, error) {
	_, ok := m.certs[keyID]
	return ok, nil
}

func (m *mockExtendedKeyStore) GetTLSCertificate(_ context.Context, keyID string, attrs *types.KeyAttributes) (tls.Certificate, error) {
	tlsCert, ok := m.tlsCerts[keyID]
	if !ok {
		return tls.Certificate{}, errors.New("TLS certificate not found")
	}
	return tlsCert, nil
}

func (m *mockExtendedKeyStore) GetKeyByID(_ context.Context, keyID string) (crypto.PrivateKey, error) {
	return m.GetKey(context.Background(), &types.KeyAttributes{CN: keyID})
}

func (m *mockExtendedKeyStore) GetSignerByID(_ context.Context, keyID string) (crypto.Signer, error) {
	return m.Signer(context.Background(), &types.KeyAttributes{CN: keyID})
}

func (m *mockExtendedKeyStore) GetDecrypterByID(_ context.Context, keyID string) (crypto.Decrypter, error) {
	return m.Decrypter(context.Background(), &types.KeyAttributes{CN: keyID})
}

func (m *mockExtendedKeyStore) KeyProvider() types.KeyProvider {
	return m.backendImpl
}

// Type maps the wrapped mockExtendedBackend's BackendType through the
// package's canonical mapping, so a store built with
// newMockExtendedKeyStore(name, types.BackendTypePKCS11) reports StorePKCS11
// here exactly as a real compositeBackend would.
func (m *mockExtendedKeyStore) Type() types.StoreType {
	return backendTypeToStoreType(m.backendImpl.Type())
}

func (m *mockExtendedKeyStore) CertStorage() certstore.CertificateStorageAdapter {
	return nil
}

func (m *mockExtendedKeyStore) SignerStore() store.SignerStorer {
	return m.signerStore
}

func (m *mockExtendedKeyStore) Close() error {
	return nil
}

func (m *mockExtendedKeyStore) CanSeal() bool {
	return false
}

func (m *mockExtendedKeyStore) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	return nil, errors.New("sealing not supported")
}

func (m *mockExtendedKeyStore) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	return nil, errors.New("unsealing not supported")
}

// setupExtendedService creates a service with extended mock backends
func setupExtendedService(t *testing.T) (*mockExtendedKeyStore, *mockExtendedKeyStore) {
	t.Helper()
	Reset()

	software := newMockExtendedKeyStore(t, "software", types.BackendTypeSoftware)
	pkcs11 := newMockExtendedKeyStore(t, "pkcs11", types.BackendTypePKCS11)

	err := Initialize(&ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]Backend{
			"software": software,
			"pkcs11":   pkcs11,
		},
		DefaultBackend: "software",
	})
	require.NoError(t, err)

	t.Cleanup(func() {
		Reset()
	})

	return software, pkcs11
}

// ========================================================================
// Test GetBackendInfo
// ========================================================================

func TestGetBackendInfo_Success(t *testing.T) {
	setupExtendedService(t)

	info, err := GetBackendInfo("software")
	assert.NoError(t, err)
	assert.NotNil(t, info)
	assert.Equal(t, "software", info.ID)
	assert.Equal(t, types.BackendTypeSoftware, info.Type)
	assert.False(t, info.HardwareBacked)
}

func TestGetBackendInfo_HardwareBacked(t *testing.T) {
	setupExtendedService(t)

	info, err := GetBackendInfo("pkcs11")
	assert.NoError(t, err)
	assert.NotNil(t, info)
	assert.Equal(t, types.BackendTypePKCS11, info.Type)
	assert.True(t, info.HardwareBacked)
}

func TestGetBackendInfo_InvalidBackend(t *testing.T) {
	setupExtendedService(t)

	_, err := GetBackendInfo("nonexistent")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

func TestGetBackendInfo_NotInitialized(t *testing.T) {
	Reset()

	_, err := GetBackendInfo("software")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrNotInitialized)
}

// ========================================================================
// Test GetBackendCapabilities
// ========================================================================

func TestGetBackendCapabilities_Success(t *testing.T) {
	setupExtendedService(t)

	caps, err := GetBackendCapabilities("software")
	assert.NoError(t, err)
	assert.True(t, caps.Signing)
	assert.True(t, caps.SymmetricEncryption)
}

func TestGetBackendCapabilities_InvalidBackend(t *testing.T) {
	setupExtendedService(t)

	_, err := GetBackendCapabilities("nonexistent")
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

// ========================================================================
// Test GenerateKeyWithBackend
// ========================================================================

func TestGenerateKeyWithBackend_RSA(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:           "test-rsa-key",
		KeyAlgorithm: x509.RSA,
	}

	key, err := GenerateKeyWithBackend(context.Background(), "software", attrs)
	assert.NoError(t, err)
	assert.NotNil(t, key)

	_, ok := key.(*rsa.PrivateKey)
	assert.True(t, ok, "expected RSA key")
}

func TestGenerateKeyWithBackend_ECDSA(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:           "test-ecdsa-key",
		KeyAlgorithm: x509.ECDSA,
	}

	key, err := GenerateKeyWithBackend(context.Background(), "pkcs11", attrs)
	assert.NoError(t, err)
	assert.NotNil(t, key)

	_, ok := key.(*ecdsa.PrivateKey)
	assert.True(t, ok, "expected ECDSA key")
}

func TestGenerateKeyWithBackend_InvalidBackend(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:           "test-key",
		KeyAlgorithm: x509.RSA,
	}

	_, err := GenerateKeyWithBackend(context.Background(), "nonexistent", attrs)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

func TestGenerateKeyWithBackend_UnsupportedAlgorithm(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:           "test-key",
		KeyAlgorithm: x509.DSA, // Unsupported
	}

	_, err := GenerateKeyWithBackend(context.Background(), "software", attrs)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported key algorithm")
}

// ========================================================================
// Test RotateKey
// ========================================================================

func TestRotateKey_Success(t *testing.T) {
	software, _ := setupExtendedService(t)
	wireKeyVersionStore(t)

	// Generate initial key
	attrs := &types.KeyAttributes{CN: "rotate-test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Rotate the key
	newKey, err := RotateKey(context.Background(), "software:::rotate-test-key")
	assert.NoError(t, err)
	assert.NotNil(t, newKey)
}

func TestRotateKey_WithoutBackendPrefix(t *testing.T) {
	software, _ := setupExtendedService(t)
	wireKeyVersionStore(t)

	// Generate initial key
	attrs := &types.KeyAttributes{CN: "rotate-test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Rotate the key (uses default backend)
	newKey, err := RotateKey(context.Background(), "rotate-test-key")
	assert.NoError(t, err)
	assert.NotNil(t, newKey)
}

func TestRotateKey_KeyNotFound(t *testing.T) {
	setupExtendedService(t)

	_, err := RotateKey(context.Background(), "nonexistent-key")
	assert.Error(t, err)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound)
}

// ========================================================================
// Test Sign and Verify
// ========================================================================

func TestSign_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key
	attrs := &types.KeyAttributes{CN: "sign-test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Sign some data
	data := []byte("test data to sign")
	signature, err := Sign(context.Background(), "software:::sign-test-key", data, nil)
	assert.NoError(t, err)
	assert.NotEmpty(t, signature)
}

func TestSign_WithOptions(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key
	attrs := &types.KeyAttributes{CN: "sign-test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Sign with SHA-512
	data := []byte("test data to sign")
	opts := &SignOptions{Hash: crypto.SHA512}
	signature, err := Sign(context.Background(), "software:::sign-test-key", data, opts)
	assert.NoError(t, err)
	assert.NotEmpty(t, signature)
}

func TestSign_KeyNotFound(t *testing.T) {
	setupExtendedService(t)

	_, err := Sign(context.Background(), "nonexistent-key", []byte("data"), nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound)
}

func TestVerify_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate an ECDSA key for easier verification
	attrs := &types.KeyAttributes{CN: "verify-test-key"}
	key, err := software.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)

	ecdsaKey := key.(*ecdsa.PrivateKey)

	// Create signature manually
	data := []byte("test data to verify")
	hasher := sha256.New()
	hasher.Write(data)
	digest := hasher.Sum(nil)

	signature, err := ecdsa.SignASN1(rand.Reader, ecdsaKey, digest)
	require.NoError(t, err)

	// Verify via service
	err = Verify(context.Background(), "software:::verify-test-key", data, signature, &types.VerifyOpts{Hash: crypto.SHA256})
	assert.NoError(t, err)
}

func TestVerify_KeyNotFound(t *testing.T) {
	setupExtendedService(t)

	err := Verify(context.Background(), "nonexistent-key", []byte("data"), []byte("sig"), nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound)
}

// ========================================================================
// Test Sign/Verify BlobCN persistence and IntegrityCheck (go-xkms#724)
// ========================================================================

// TestSign_WithBlobCN_PersistsSignature verifies that SignOptions.BlobCN
// causes Sign to persist the digest and signature through the backend's
// SignerStore, readable back by the same key attributes and blob CN.
func TestSign_WithBlobCN_PersistsSignature(t *testing.T) {
	software, _ := setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "blob-cn-sign-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	data := []byte("blob contents")
	signature, err := Sign(context.Background(), "software:::blob-cn-sign-key", data, &SignOptions{
		Hash:   crypto.SHA256,
		BlobCN: "config-v1",
	})
	require.NoError(t, err)
	require.NotEmpty(t, signature)

	hasher := sha256.New()
	hasher.Write(data)
	wantDigest := hasher.Sum(nil)

	gotDigest, gotSignature, err := software.SignerStore().GetSignature(&store.SignerOpts{
		KeyAttributes: attrs,
		BlobCN:        "config-v1",
	})
	require.NoError(t, err)
	assert.Equal(t, wantDigest, gotDigest)
	assert.Equal(t, signature, gotSignature)
}

// TestSign_WithoutBlobCN_DoesNotPersist verifies that Sign leaves the
// SignerStore untouched when SignOptions.BlobCN is unset, matching the
// behavior before BlobCN existed.
func TestSign_WithoutBlobCN_DoesNotPersist(t *testing.T) {
	software, _ := setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "no-blob-cn-sign-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	_, err = Sign(context.Background(), "software:::no-blob-cn-sign-key", []byte("blob contents"), nil)
	require.NoError(t, err)

	_, _, err = software.SignerStore().GetSignature(&store.SignerOpts{KeyAttributes: attrs})
	require.Error(t, err)
	var notFound *store.ErrSignatureNotFound
	assert.ErrorAs(t, err, &notFound)
}

// TestVerify_IntegrityCheck_UntamperedBlobPasses verifies that verifying the
// exact blob that was signed under BlobCN passes with IntegrityCheck set.
func TestVerify_IntegrityCheck_UntamperedBlobPasses(t *testing.T) {
	software, _ := setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "integrity-key"}
	_, err := software.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)

	data := []byte("the real blob")
	signature, err := Sign(context.Background(), "software:::integrity-key", data, &SignOptions{
		Hash:   crypto.SHA256,
		BlobCN: "release-notes",
	})
	require.NoError(t, err)

	err = Verify(context.Background(), "software:::integrity-key", data, signature, &types.VerifyOpts{
		Hash:           crypto.SHA256,
		BlobCN:         "release-notes",
		IntegrityCheck: true,
	})
	assert.NoError(t, err)
}

// TestVerify_IntegrityCheck_TamperedBlobFails verifies that a substitute blob
// -- validly signed by the same key, but not the one recorded for this
// BlobCN -- fails Verify when IntegrityCheck is set, even though its
// signature alone would verify.
func TestVerify_IntegrityCheck_TamperedBlobFails(t *testing.T) {
	software, _ := setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "integrity-tamper-key"}
	_, err := software.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)

	original := []byte("the real blob")
	_, err = Sign(context.Background(), "software:::integrity-tamper-key", original, &SignOptions{
		Hash:   crypto.SHA256,
		BlobCN: "release-notes",
	})
	require.NoError(t, err)

	// A validly signed substitute for the same key, produced separately (so
	// it does not overwrite the "release-notes" record above).
	tampered := []byte("a tampered blob")
	tamperedSig, err := Sign(context.Background(), "software:::integrity-tamper-key", tampered, &SignOptions{
		Hash: crypto.SHA256,
	})
	require.NoError(t, err)

	err = Verify(context.Background(), "software:::integrity-tamper-key", tampered, tamperedSig, &types.VerifyOpts{
		Hash:           crypto.SHA256,
		BlobCN:         "release-notes",
		IntegrityCheck: true,
	})
	require.Error(t, err)
	assert.ErrorIs(t, err, types.ErrIntegrityCheckFailed)
}

// TestVerify_IntegrityCheckUnset_UnchangedBehavior verifies that leaving
// IntegrityCheck unset performs only the cryptographic check, unaffected by
// blob substitution -- the pre-#724 behavior.
func TestVerify_IntegrityCheckUnset_UnchangedBehavior(t *testing.T) {
	software, _ := setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "no-integrity-key"}
	_, err := software.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)

	original := []byte("the real blob")
	_, err = Sign(context.Background(), "software:::no-integrity-key", original, &SignOptions{
		Hash:   crypto.SHA256,
		BlobCN: "release-notes",
	})
	require.NoError(t, err)

	tampered := []byte("a tampered blob")
	tamperedSig, err := Sign(context.Background(), "software:::no-integrity-key", tampered, &SignOptions{Hash: crypto.SHA256})
	require.NoError(t, err)

	err = Verify(context.Background(), "software:::no-integrity-key", tampered, tamperedSig, &types.VerifyOpts{Hash: crypto.SHA256})
	assert.NoError(t, err)
}

// TestVerify_IntegrityCheck_StoreReadFailureIsTypedError verifies that a
// SignerStore lookup failure (here, no record for the requested BlobCN)
// surfaces as the store's typed error rather than a silent pass.
func TestVerify_IntegrityCheck_StoreReadFailureIsTypedError(t *testing.T) {
	software, _ := setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "integrity-store-error-key"}
	_, err := software.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)

	data := []byte("blob contents")
	signature, err := Sign(context.Background(), "software:::integrity-store-error-key", data, &SignOptions{Hash: crypto.SHA256})
	require.NoError(t, err)

	err = Verify(context.Background(), "software:::integrity-store-error-key", data, signature, &types.VerifyOpts{
		Hash:           crypto.SHA256,
		BlobCN:         "never-persisted",
		IntegrityCheck: true,
	})
	require.Error(t, err)
	var notFound *store.ErrSignatureNotFound
	assert.ErrorAs(t, err, &notFound)
}

// ========================================================================
// Test Encrypt and Decrypt
// ========================================================================

func TestEncrypt_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a symmetric key
	attrs := &types.KeyAttributes{CN: "encrypt-test-key"}
	_, err := software.backendImpl.GenerateSymmetricKey(context.Background(), attrs)
	require.NoError(t, err)

	// Encrypt some data
	plaintext := []byte("secret data")
	encrypted, err := Encrypt(context.Background(), "software:::encrypt-test-key", plaintext, nil)
	assert.NoError(t, err)
	assert.NotNil(t, encrypted)
	assert.NotEqual(t, plaintext, encrypted.Ciphertext)
}

func TestDecrypt_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a symmetric key
	attrs := &types.KeyAttributes{CN: "decrypt-test-key"}
	_, err := software.backendImpl.GenerateSymmetricKey(context.Background(), attrs)
	require.NoError(t, err)

	// Encrypt then decrypt
	originalData := []byte("secret data")
	encrypted, err := Encrypt(context.Background(), "software:::decrypt-test-key", originalData, nil)
	require.NoError(t, err)

	decrypted, err := Decrypt(context.Background(), "software:::decrypt-test-key", encrypted, nil)
	assert.NoError(t, err)
	assert.Equal(t, originalData, decrypted)
}

func TestEncrypt_KeyNotFound(t *testing.T) {
	setupExtendedService(t)

	_, err := Encrypt(context.Background(), "nonexistent-key", []byte("data"), nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound)
}

// ========================================================================
// Test Certificate Chain Operations
// ========================================================================

func TestSaveCertificateChain_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key and certificate
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "cert-chain-key"})
	require.NoError(t, err)

	cert := createTestCert(t, "cert-chain-key", key.(crypto.Signer))
	chain := []*x509.Certificate{cert}

	// Save the chain using the full key ID
	err = SaveCertificateChainByID(context.Background(), "software:::cert-chain-key", chain)
	assert.NoError(t, err)

	// Verify it was saved - check using full key ID since that's what the service passes
	savedChain, ok := software.certChains["software:::cert-chain-key"]
	assert.True(t, ok)
	assert.Len(t, savedChain, 1)
}

func TestCertificateChain_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key and certificate
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "cert-chain-key"})
	require.NoError(t, err)

	cert := createTestCert(t, "cert-chain-key", key.(crypto.Signer))
	// Store using full key ID since that's what the service will use for retrieval
	software.certChains["software:::cert-chain-key"] = []*x509.Certificate{cert}

	// Retrieve the chain
	chain, err := CertificateChainByID(context.Background(), "software:::cert-chain-key")
	assert.NoError(t, err)
	assert.Len(t, chain, 1)
	assert.Equal(t, cert, chain[0])
}

func TestCertificateChain_NotFound(t *testing.T) {
	setupExtendedService(t)

	_, err := CertificateChainByID(context.Background(), "nonexistent-key")
	assert.Error(t, err)
}

// ========================================================================
// Test CertificateExists
// ========================================================================

func TestCertificateExists_True(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key and certificate
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "exists-test-key"})
	require.NoError(t, err)

	cert := createTestCert(t, "exists-test-key", key.(crypto.Signer))
	// Store using full key ID since that's what the service will check
	software.certs["software:::exists-test-key"] = cert

	exists, err := CertificateExistsByID(context.Background(), "software:::exists-test-key")
	assert.NoError(t, err)
	assert.True(t, exists)
}

func TestCertificateExists_False(t *testing.T) {
	setupExtendedService(t)

	exists, err := CertificateExistsByID(context.Background(), "nonexistent-key")
	assert.NoError(t, err)
	assert.False(t, exists)
}

// ========================================================================
// Test TLSCertificateByID
// ========================================================================

func TestTLSCertificateByID_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Setup TLS certificate in mock
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "tls-test-key"})
	require.NoError(t, err)

	cert := createTestCert(t, "tls-test-key", key.(crypto.Signer))
	tlsCert := tls.Certificate{
		Certificate: [][]byte{cert.Raw},
		PrivateKey:  key,
		Leaf:        cert,
	}
	// Store using full key ID since that's what the service will pass
	software.tlsCerts["software:::tls-test-key"] = tlsCert

	// Retrieve via service
	result, err := TLSCertificateByID(context.Background(), "software:::tls-test-key")
	assert.NoError(t, err)
	assert.NotNil(t, result.PrivateKey)
	assert.Equal(t, cert, result.Leaf)
}

func TestTLSCertificateByID_NotFound(t *testing.T) {
	setupExtendedService(t)

	_, err := TLSCertificateByID(context.Background(), "nonexistent-key")
	assert.Error(t, err)
}

// ========================================================================
// Test Import/Export Operations
// ========================================================================

func TestGetImportParameters_Success(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "import-test-key"}
	params, err := GetImportParameters(context.Background(), "software", attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	assert.NoError(t, err)
	assert.NotNil(t, params)
	assert.NotNil(t, params.WrappingPublicKey)
	assert.NotNil(t, params.ImportToken)
}

func TestGetImportParameters_InvalidBackend(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "import-test-key"}
	_, err := GetImportParameters(context.Background(), "nonexistent", attrs, backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

func TestWrapKey_Success(t *testing.T) {
	setupExtendedService(t)

	params := &backend.ImportParameters{
		Algorithm:   backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
		ImportToken: []byte("test-token"),
	}

	wrapped, err := WrapKey(context.Background(), "software", []byte("key-material"), params)
	assert.NoError(t, err)
	assert.NotNil(t, wrapped)
	assert.NotEmpty(t, wrapped.WrappedKey)
}

func TestUnwrapKey_Success(t *testing.T) {
	setupExtendedService(t)

	params := &backend.ImportParameters{
		Algorithm:   backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
		ImportToken: []byte("test-token"),
	}

	wrapped := &backend.WrappedKeyMaterial{
		WrappedKey: []byte("wrapped:secret-key"),
		Algorithm:  backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
	}

	unwrapped, err := UnwrapKey(context.Background(), "software", wrapped, params)
	assert.NoError(t, err)
	assert.Equal(t, []byte("secret-key"), unwrapped)
}

func TestImportKey_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "imported-key"}
	wrapped := &backend.WrappedKeyMaterial{
		WrappedKey: []byte("wrapped:key-data"),
		Algorithm:  backend.WrappingAlgorithmRSAES_OAEP_SHA_256,
	}

	err := ImportKey(context.Background(), "software", attrs, wrapped)
	assert.NoError(t, err)

	// Verify key was imported
	_, ok := software.backendImpl.keys["imported-key"]
	assert.True(t, ok)
}

func TestExportKey_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key to export
	attrs := &types.KeyAttributes{CN: "export-test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Export the key
	wrapped, err := ExportKey(context.Background(), "software:::export-test-key", backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	assert.NoError(t, err)
	assert.NotNil(t, wrapped)
	assert.NotEmpty(t, wrapped.WrappedKey)
}

func TestExportKey_KeyNotFound(t *testing.T) {
	setupExtendedService(t)

	_, err := ExportKey(context.Background(), "nonexistent-key", backend.WrappingAlgorithmRSAES_OAEP_SHA_256)
	assert.Error(t, err)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound)
}

// ========================================================================
// Test CopyKey
// ========================================================================

func TestCopyKey_Success(t *testing.T) {
	software, pkcs11 := setupExtendedService(t)

	// Generate source key
	attrs := &types.KeyAttributes{CN: "copy-source-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Copy to pkcs11
	err = CopyKey(context.Background(), "software:::copy-source-key", "pkcs11", nil)
	assert.NoError(t, err)

	// Verify key exists in pkcs11
	_, ok := pkcs11.backendImpl.keys["copy-source-key"]
	assert.True(t, ok)
}

func TestCopyKey_SourceNotFound(t *testing.T) {
	setupExtendedService(t)

	err := CopyKey(context.Background(), "nonexistent-key", "pkcs11", nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound)
}

func TestCopyKey_InvalidDestBackend(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate source key
	attrs := &types.KeyAttributes{CN: "copy-source-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	err = CopyKey(context.Background(), "software:::copy-source-key", "nonexistent", nil)
	assert.Error(t, err)
}

// ========================================================================
// Test Symmetric Key Operations
// ========================================================================

func TestGenerateSymmetricKey_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "sym-key-test"}
	symKey, err := GenerateSymmetricKey(context.Background(), "software", attrs)
	assert.NoError(t, err)
	assert.NotNil(t, symKey)
	assert.Equal(t, "AES-256-GCM", symKey.Algorithm())
	assert.Equal(t, 256, symKey.KeySize())

	// Verify key was stored
	_, ok := software.backendImpl.symKeys["sym-key-test"]
	assert.True(t, ok)
}

func TestGenerateSymmetricKey_InvalidBackend(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "sym-key-test"}
	_, err := GenerateSymmetricKey(context.Background(), "nonexistent", attrs)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

func TestGetSymmetricKey_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key first
	attrs := &types.KeyAttributes{CN: "get-sym-key-test"}
	_, err := software.backendImpl.GenerateSymmetricKey(context.Background(), attrs)
	require.NoError(t, err)

	// Get it via service
	symKey, err := GetSymmetricKey(context.Background(), "software:::get-sym-key-test")
	assert.NoError(t, err)
	assert.NotNil(t, symKey)
	assert.Equal(t, "AES-256-GCM", symKey.Algorithm())
}

func TestGetSymmetricKey_NotFound(t *testing.T) {
	setupExtendedService(t)

	_, err := GetSymmetricKey(context.Background(), "nonexistent-key")
	assert.Error(t, err)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound)
}

// ========================================================================
// Test Input Validation
// ========================================================================

func TestInputValidation_InvalidBackendName(t *testing.T) {
	setupExtendedService(t)

	// Test various functions with invalid backend names
	_, err := GetBackendInfo("../../../etc/passwd")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid backend name")

	_, err = GetBackendCapabilities("<script>alert('xss')</script>")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid backend name")
}

func TestInputValidation_InvalidKeyReference(t *testing.T) {
	setupExtendedService(t)

	// Test various functions with invalid key references
	_, err := RotateKey(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")

	_, err = Sign(context.Background(), "", []byte("data"), nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")

	// Test SignerByID with invalid key ID
	_, err = SignerByID(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")

	// Test DecrypterByID with invalid key ID
	_, err = DecrypterByID(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")

	// Test SaveCertificateByID with invalid key reference
	err = SaveCertificateByID(context.Background(), "", nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key")

	// Test CertificateByID with invalid key reference
	_, err = CertificateByID(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key")

	// Test DeleteCertificateByID with invalid key reference
	err = DeleteCertificateByID(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key")

	// Test KeyByID with invalid key reference
	_, err = KeyByID(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key")

	// Test SaveCertificateChainByID with invalid key reference
	err = SaveCertificateChainByID(context.Background(), "", nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key")

	// Test CertificateChainByID with invalid key reference
	_, err = CertificateChainByID(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key")

	// Test CertificateExistsByID with invalid key reference
	_, err = CertificateExistsByID(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key")

	// Test WrapKey with invalid backend name
	_, err = WrapKey(context.Background(), "", nil, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid backend name")

	// Test UnwrapKey with invalid backend name
	_, err = UnwrapKey(context.Background(), "", nil, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid backend name")

	// Test ImportKey with invalid backend name
	err = ImportKey(context.Background(), "", nil, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid backend name")

	// Test DeleteKeyByID with invalid key ID
	err = DeleteKeyByID(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")
}

// ========================================================================
// Test GenerateKey simplified API
// ========================================================================

func TestGenerateKey_RSA(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:           "test-rsa-key",
		KeyAlgorithm: x509.RSA,
		RSAAttributes: &types.RSAAttributes{
			KeySize: 2048,
		},
	}

	key, err := GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	require.NotNil(t, key)

	_, ok := key.(*rsa.PrivateKey)
	assert.True(t, ok, "expected RSA private key")
}

func TestGenerateKey_ECDSA(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:           "test-ecdsa-key",
		KeyAlgorithm: x509.ECDSA,
		ECCAttributes: &types.ECCAttributes{
			Curve: elliptic.P256(),
		},
	}

	key, err := GenerateKey(context.Background(), attrs)
	require.NoError(t, err)
	require.NotNil(t, key)

	_, ok := key.(*ecdsa.PrivateKey)
	assert.True(t, ok, "expected ECDSA private key")
}

func TestGenerateKey_Ed25519(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:           "test-ed25519-key",
		KeyAlgorithm: x509.Ed25519,
	}

	// The mock returns not implemented error for Ed25519
	_, err := GenerateKey(context.Background(), attrs)
	assert.Error(t, err)
}

func TestGenerateKey_UnsupportedAlgorithm(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:           "test-unknown-key",
		KeyAlgorithm: x509.PublicKeyAlgorithm(999), // Unknown algorithm
	}

	_, err := GenerateKey(context.Background(), attrs)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "unsupported key algorithm")
}

func TestGenerateKey_NotInitialized(t *testing.T) {
	Reset()

	attrs := &types.KeyAttributes{
		CN:           "test-key",
		KeyAlgorithm: x509.RSA,
	}

	_, err := GenerateKey(context.Background(), attrs)
	assert.Error(t, err)
}

// ========================================================================
// Test Key simplified API
// ========================================================================

func TestKey_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// First generate a key
	attrs := &types.KeyAttributes{
		CN:           "test-key-retrieve",
		KeyAlgorithm: x509.RSA,
		RSAAttributes: &types.RSAAttributes{
			KeySize: 2048,
		},
	}

	_, err := GenerateKey(context.Background(), attrs)
	require.NoError(t, err)

	// Now retrieve it
	key, err := Key(context.Background(), attrs)
	require.NoError(t, err)
	require.NotNil(t, key)

	// Should be the same key
	_, ok := key.(*rsa.PrivateKey)
	assert.True(t, ok)

	_ = software // suppress unused warning
}

func TestKey_NotFound(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN: "non-existent-key",
	}

	_, err := Key(context.Background(), attrs)
	assert.Error(t, err)
}

func TestKey_NotInitialized(t *testing.T) {
	Reset()

	attrs := &types.KeyAttributes{
		CN: "test-key",
	}

	_, err := Key(context.Background(), attrs)
	assert.Error(t, err)
}

// ========================================================================
// Additional Error Path Tests
// ========================================================================

func TestVerify_InvalidKeyReference(t *testing.T) {
	setupExtendedService(t)

	err := Verify(context.Background(), "", []byte("data"), []byte("sig"), nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")
}

func TestVerify_WithNilOpts(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate an ECDSA key
	attrs := &types.KeyAttributes{CN: "verify-nil-opts-key"}
	key, err := software.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)

	ecdsaKey := key.(*ecdsa.PrivateKey)

	// Create signature manually with SHA256
	data := []byte("test data")
	hasher := sha256.New()
	hasher.Write(data)
	digest := hasher.Sum(nil)

	signature, err := ecdsa.SignASN1(rand.Reader, ecdsaKey, digest)
	require.NoError(t, err)

	// Verify with nil opts (should use default SHA256)
	err = Verify(context.Background(), "software:::verify-nil-opts-key", data, signature, nil)
	assert.NoError(t, err)
}

func TestVerify_WithZeroHash(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate an ECDSA key
	attrs := &types.KeyAttributes{CN: "verify-zero-hash-key"}
	key, err := software.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)

	ecdsaKey := key.(*ecdsa.PrivateKey)

	// Create signature manually with SHA256
	data := []byte("test data")
	hasher := sha256.New()
	hasher.Write(data)
	digest := hasher.Sum(nil)

	signature, err := ecdsa.SignASN1(rand.Reader, ecdsaKey, digest)
	require.NoError(t, err)

	// Verify with zero Hash (should use default SHA256)
	err = Verify(context.Background(), "software:::verify-zero-hash-key", data, signature, &types.VerifyOpts{Hash: 0})
	assert.NoError(t, err)
}

func TestEncrypt_InvalidKeyReference(t *testing.T) {
	setupExtendedService(t)

	_, err := Encrypt(context.Background(), "", []byte("data"), nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")
}

func TestDecrypt_InvalidKeyReference(t *testing.T) {
	setupExtendedService(t)

	_, err := Decrypt(context.Background(), "", nil, nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")
}

func TestDecrypt_KeyNotFound(t *testing.T) {
	setupExtendedService(t)

	_, err := Decrypt(context.Background(), "nonexistent-key", nil, nil)
	assert.Error(t, err)
	assert.ErrorIs(t, err, backend.ErrKeyNotFound)
}

func TestSign_WithNilOpts(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate an ECDSA key
	attrs := &types.KeyAttributes{CN: "sign-nil-opts-key"}
	_, err := software.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)

	data := []byte("test data")
	signature, err := Sign(context.Background(), "software:::sign-nil-opts-key", data, nil)
	assert.NoError(t, err)
	assert.NotEmpty(t, signature)
}

func TestSign_WithZeroHash(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate an ECDSA key
	attrs := &types.KeyAttributes{CN: "sign-zero-hash-key"}
	_, err := software.GenerateECDSA(context.Background(), attrs)
	require.NoError(t, err)

	data := []byte("test data")
	signature, err := Sign(context.Background(), "software:::sign-zero-hash-key", data, &SignOptions{Hash: 0})
	assert.NoError(t, err)
	assert.NotEmpty(t, signature)
}

func TestCopyKey_InvalidSourceKeyRef(t *testing.T) {
	setupExtendedService(t)

	err := CopyKey(context.Background(), "", "pkcs11", nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")
}

func TestGetImportParameters_InvalidBackendName(t *testing.T) {
	setupExtendedService(t)

	_, err := GetImportParameters(context.Background(), "", nil, "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid backend name")
}

func TestGenerateSymmetricKey_InvalidBackendName(t *testing.T) {
	setupExtendedService(t)

	_, err := GenerateSymmetricKey(context.Background(), "", nil)
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid backend name")
}

func TestGetSymmetricKey_InvalidKeyRef(t *testing.T) {
	setupExtendedService(t)

	_, err := GetSymmetricKey(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")
}

func TestExportKey_InvalidKeyRef(t *testing.T) {
	setupExtendedService(t)

	_, err := ExportKey(context.Background(), "", "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key ID")
}

// ========================================================================
// Test Primary API - Functions with 0% coverage
// ========================================================================

func TestParseCertificateID_Success(t *testing.T) {
	setupExtendedService(t)

	tests := []struct {
		name       string
		input      string
		expectCN   string
		expectType types.StoreType
	}{
		{
			name:     "shorthand - keyname only",
			input:    "my-key",
			expectCN: "my-key",
		},
		{
			name:     "explicit empty segments",
			input:    ":::my-key",
			expectCN: "my-key",
		},
		{
			name:       "backend only",
			input:      "pkcs11:::my-key",
			expectCN:   "my-key",
			expectType: "pkcs11",
		},
		{
			name:       "full specification",
			input:      "software:signing:rsa:my-key",
			expectCN:   "my-key",
			expectType: "software",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			attrs, err := ParseCertificateID(tt.input)
			assert.NoError(t, err)
			assert.NotNil(t, attrs)
			assert.Equal(t, tt.expectCN, attrs.CN)
			if tt.expectType != "" {
				assert.Equal(t, tt.expectType, attrs.StoreType)
			}
		})
	}
}

func TestParseCertificateID_InvalidInput(t *testing.T) {
	setupExtendedService(t)

	_, err := ParseCertificateID("")
	assert.Error(t, err)
}

func TestSigner_PrimaryAPI_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key
	attrs := &types.KeyAttributes{CN: "signer-test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Get signer using primary API (attrs-based)
	signer, err := Signer(context.Background(), attrs)
	assert.NoError(t, err)
	assert.NotNil(t, signer)

	// Verify we can sign with it
	data := []byte("test data")
	hasher := sha256.New()
	hasher.Write(data)
	digest := hasher.Sum(nil)

	signature, err := signer.Sign(rand.Reader, digest, crypto.SHA256)
	assert.NoError(t, err)
	assert.NotEmpty(t, signature)
}

func TestSigner_PrimaryAPI_KeyNotFound(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "nonexistent-key"}
	_, err := Signer(context.Background(), attrs)
	assert.Error(t, err)
}

func TestDecrypter_PrimaryAPI_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate an RSA key
	attrs := &types.KeyAttributes{CN: "decrypter-test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Get decrypter using primary API (attrs-based)
	decrypter, err := Decrypter(context.Background(), attrs)
	assert.NoError(t, err)
	assert.NotNil(t, decrypter)
}

func TestDecrypter_PrimaryAPI_KeyNotFound(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "nonexistent-key"}
	_, err := Decrypter(context.Background(), attrs)
	assert.Error(t, err)
}

func TestDeleteKey_PrimaryAPI_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key
	attrs := &types.KeyAttributes{CN: "delete-test-key"}
	_, err := software.GenerateRSA(context.Background(), attrs)
	require.NoError(t, err)

	// Delete using primary API (attrs-based)
	err = DeleteKey(context.Background(), attrs)
	assert.NoError(t, err)

	// Verify key is deleted
	_, err = software.GetKey(context.Background(), attrs)
	assert.Error(t, err)
}

func TestDeleteKey_PrimaryAPI_KeyNotFound(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "nonexistent-key"}
	err := DeleteKey(context.Background(), attrs)
	assert.Error(t, err)
}

func TestCertificate_PrimaryAPI_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key and cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "cert-test-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "cert-test-key", key.(crypto.Signer))

	// Save the cert
	err = software.SaveCert(context.Background(), "cert-test-key", cert)
	require.NoError(t, err)

	// Retrieve using primary API (attrs-based)
	attrs := &types.KeyAttributes{CN: "cert-test-key"}
	retrievedCert, err := Certificate(context.Background(), attrs)
	assert.NoError(t, err)
	assert.Equal(t, cert, retrievedCert)
}

func TestCertificate_PrimaryAPI_NotFound(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "nonexistent-cert"}
	_, err := Certificate(context.Background(), attrs)
	assert.Error(t, err)
}

func TestSaveCertificate_PrimaryAPI_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key and cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "save-cert-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "save-cert-key", key.(crypto.Signer))

	// Save using primary API (attrs-based)
	attrs := &types.KeyAttributes{CN: "save-cert-key"}
	err = SaveCertificate(context.Background(), attrs, cert)
	assert.NoError(t, err)

	// Verify it was saved
	retrievedCert, err := software.GetCert(context.Background(), "save-cert-key")
	assert.NoError(t, err)
	assert.Equal(t, cert, retrievedCert)
}

func TestDeleteCertificate_PrimaryAPI_Success(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key and cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "del-cert-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "del-cert-key", key.(crypto.Signer))

	// Save the cert
	err = software.SaveCert(context.Background(), "del-cert-key", cert)
	require.NoError(t, err)

	// Delete using primary API (attrs-based)
	attrs := &types.KeyAttributes{CN: "del-cert-key"}
	err = DeleteCertificate(context.Background(), attrs)
	assert.NoError(t, err)

	// Verify it was deleted
	_, err = software.GetCert(context.Background(), "del-cert-key")
	assert.Error(t, err)
}

func TestCertificateChain_Success_PrimaryAPI(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key and cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "chain-test-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "chain-test-key", key.(crypto.Signer))
	software.certChains["chain-test-key"] = []*x509.Certificate{cert}

	// Retrieve using primary API (attrs-based)
	attrs := &types.KeyAttributes{CN: "chain-test-key"}
	chain, err := CertificateChain(context.Background(), attrs)
	assert.NoError(t, err)
	assert.Len(t, chain, 1)
	assert.Equal(t, cert, chain[0])
}

func TestSaveCertificateChain_Success_PrimaryAPI(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key and cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "save-chain-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "save-chain-key", key.(crypto.Signer))
	chain := []*x509.Certificate{cert}

	// Save using primary API (attrs-based)
	attrs := &types.KeyAttributes{CN: "save-chain-key"}
	err = SaveCertificateChain(context.Background(), attrs, chain)
	assert.NoError(t, err)

	// Verify it was saved
	savedChain, ok := software.certChains["save-chain-key"]
	assert.True(t, ok)
	assert.Len(t, savedChain, 1)
}

func TestCertificateExists_Success_PrimaryAPI(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Generate a key and cert
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "exists-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "exists-key", key.(crypto.Signer))
	software.certs["exists-key"] = cert

	// Check using primary API (attrs-based)
	attrs := &types.KeyAttributes{CN: "exists-key"}
	exists, err := CertificateExists(context.Background(), attrs)
	assert.NoError(t, err)
	assert.True(t, exists)
}

func TestCertificateExists_False_PrimaryAPI(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "nonexistent-key"}
	exists, err := CertificateExists(context.Background(), attrs)
	assert.NoError(t, err)
	assert.False(t, exists)
}

func TestTLSCertificate_Success_PrimaryAPI(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Setup TLS certificate in mock
	key, err := software.GenerateRSA(context.Background(), &types.KeyAttributes{CN: "tls-key"})
	require.NoError(t, err)
	cert := createTestCert(t, "tls-key", key.(crypto.Signer))
	tlsCert := tls.Certificate{
		Certificate: [][]byte{cert.Raw},
		PrivateKey:  key,
		Leaf:        cert,
	}
	software.tlsCerts["tls-key"] = tlsCert

	// Retrieve using primary API (attrs-based)
	attrs := &types.KeyAttributes{CN: "tls-key"}
	result, err := TLSCertificate(context.Background(), attrs)
	assert.NoError(t, err)
	assert.NotNil(t, result.PrivateKey)
	assert.Equal(t, cert, result.Leaf)
}

func TestTLSCertificate_NotFound_PrimaryAPI(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{CN: "nonexistent-key"}
	_, err := TLSCertificate(context.Background(), attrs)
	assert.Error(t, err)
}

// ========================================================================
// Test BackendFor
// ========================================================================

func TestBackendFor_WithBackendName(t *testing.T) {
	software, pkcs11 := setupExtendedService(t)

	// Backend, not StoreType, is what BackendFor resolves the registry
	// lookup by (go-xkms#312).
	attrs := &types.KeyAttributes{
		CN:      "test-key",
		Backend: "pkcs11",
	}

	ks, err := BackendFor(attrs)
	assert.NoError(t, err)
	assert.Equal(t, pkcs11, ks)

	attrs.Backend = "software"
	ks, err = BackendFor(attrs)
	assert.NoError(t, err)
	assert.Equal(t, software, ks)
}

func TestBackendFor_WithoutStoreType(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Should return default backend when StoreType is empty
	attrs := &types.KeyAttributes{
		CN:        "test-key",
		StoreType: "",
	}

	ks, err := BackendFor(attrs)
	assert.NoError(t, err)
	assert.Equal(t, software, ks) // software is default
}

func TestBackendFor_NilAttrs(t *testing.T) {
	software, _ := setupExtendedService(t)

	// Should return default backend when attrs is nil
	ks, err := BackendFor(nil)
	assert.NoError(t, err)
	assert.Equal(t, software, ks)
}

// TestBackendFor_InvalidStoreTypeUsesDefault proves StoreType is a label,
// never a registry lookup key: an unrecognised StoreType with no Backend
// set does not error, it resolves the default backend exactly like an
// attrs with neither field set would.
func TestBackendFor_InvalidStoreTypeUsesDefault(t *testing.T) {
	software, _ := setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:        "test-key",
		StoreType: "nonexistent",
	}

	ks, err := BackendFor(attrs)
	assert.NoError(t, err)
	assert.Equal(t, software, ks)
}

// TestBackendFor_InvalidBackendName proves an unresolvable Backend name
// does error, unlike StoreType.
func TestBackendFor_InvalidBackendName(t *testing.T) {
	setupExtendedService(t)

	attrs := &types.KeyAttributes{
		CN:      "test-key",
		Backend: "nonexistent",
	}

	_, err := BackendFor(attrs)
	assert.Error(t, err)
	assert.ErrorIs(t, err, ErrBackendNotFound)
}

// ========================================================================
// Test TLSCertificateByID error paths
// ========================================================================

func TestTLSCertificateByID_InvalidKeyRef(t *testing.T) {
	setupExtendedService(t)

	_, err := TLSCertificateByID(context.Background(), "")
	assert.Error(t, err)
	assert.Contains(t, err.Error(), "invalid key")
}

// ========================================================================
// Test setter methods and accessors for optional subsystems
// ========================================================================

func TestSetWebAuthn_NilSet(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)

	// Initially nil
	assert.Nil(t, svc.webauthnService.Load())

	// Set nil and verify
	svc.SetWebAuthn(nil)
	assert.Nil(t, svc.webauthnService.Load())
}

func TestCeremonyService_NilByDefault(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)

	// CeremonyService should return nil by default
	result := svc.CeremonyService()
	assert.Nil(t, result)
}

func TestSetCeremonyService_AndGet(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)

	// Set a dummy ceremony service (stored as any)
	type mockCeremony struct{ Name string }
	mock := &mockCeremony{Name: "test-ceremony"}
	svc.SetCeremonyService(mock)

	// Retrieve and type-assert
	result := svc.CeremonyService()
	require.NotNil(t, result)
	mc, ok := result.(*mockCeremony)
	require.True(t, ok)
	assert.Equal(t, "test-ceremony", mc.Name)
}

func TestCA_NilByDefault(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)

	// CA should be nil by default
	assert.Nil(t, svc.CA())
}

func TestSetCA_NilSet(t *testing.T) {
	setupService(t)
	svc, err := Get()
	require.NoError(t, err)

	svc.SetCA(nil)
	assert.Nil(t, svc.CA())
}

// ========================================================================
// Test Error Types - Error() and Unwrap() coverage
// ========================================================================

func TestErrBackendUnsupported_Error_AllBranches(t *testing.T) {
	// With backend and detail
	e1 := &ErrBackendUnsupported{
		Sentinel: ErrOperationNotSupported,
		Backend:  "tpm2",
		Detail:   "import not available",
	}
	assert.Contains(t, e1.Error(), "tpm2")
	assert.Contains(t, e1.Error(), "import not available")
	assert.ErrorIs(t, e1, ErrOperationNotSupported)

	// With backend only
	e2 := &ErrBackendUnsupported{
		Sentinel: ErrOperationNotSupported,
		Backend:  "pkcs11",
	}
	assert.Contains(t, e2.Error(), "pkcs11")
	assert.NotContains(t, e2.Error(), "backend pkcs11:")

	// Without backend or detail (sentinel only)
	e3 := &ErrBackendUnsupported{
		Sentinel: ErrOperationNotSupported,
	}
	assert.Equal(t, ErrOperationNotSupported.Error(), e3.Error())
	assert.ErrorIs(t, e3, ErrOperationNotSupported)

	// With a precise cause: both the sentinel and the cause match.
	e4 := &ErrBackendUnsupported{
		Sentinel: ErrOperationNotSupported,
		Backend:  "awskms",
		Detail:   backend.ErrExportNotSupported.Error(),
		Cause:    backend.ErrExportNotSupported,
	}
	assert.ErrorIs(t, e4, ErrOperationNotSupported)
	assert.ErrorIs(t, e4, backend.ErrExportNotSupported)
	assert.NotErrorIs(t, e3, backend.ErrExportNotSupported)
}

func TestErrOperationWrap_Error_AllBranches(t *testing.T) {
	// With detail and err
	innerErr := errors.New("inner error")
	e1 := &ErrOperationWrap{
		Sentinel: ErrSigningFailed,
		Detail:   "signing RSA",
		Err:      innerErr,
	}
	assert.Contains(t, e1.Error(), "signing RSA")
	assert.Contains(t, e1.Error(), "inner error")
	assert.ErrorIs(t, e1, ErrSigningFailed)
	assert.ErrorIs(t, e1, innerErr)

	// With detail only
	e2 := &ErrOperationWrap{
		Sentinel: ErrSigningFailed,
		Detail:   "no signer",
	}
	assert.Contains(t, e2.Error(), "no signer")
	assert.NotContains(t, e2.Error(), ": :")

	// Sentinel only
	e3 := &ErrOperationWrap{
		Sentinel: ErrSigningFailed,
	}
	assert.Equal(t, ErrSigningFailed.Error(), e3.Error())

	// Unwrap returns both sentinel and err
	unwrapped := e1.Unwrap()
	assert.Len(t, unwrapped, 2)

	// Unwrap with nil err returns only sentinel
	unwrapped2 := e2.Unwrap()
	assert.Len(t, unwrapped2, 1)
}

func TestErrKeyIDParse_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("bad format")
	e := &ErrKeyIDParse{Err: inner}
	assert.Contains(t, e.Error(), "invalid key ID")
	assert.Contains(t, e.Error(), "bad format")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrBackendNameValidation_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("contains slashes")
	e := &ErrBackendNameValidation{Err: inner}
	assert.Contains(t, e.Error(), "invalid backend name")
	assert.Contains(t, e.Error(), "contains slashes")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrKeyProviderNameValidation_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("too long")
	e := &ErrKeyProviderNameValidation{Err: inner}
	assert.Contains(t, e.Error(), "invalid key provider name")
	assert.Contains(t, e.Error(), "too long")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrCertOperation_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("storage full")
	e := &ErrCertOperation{Operation: "save certificate", Err: inner}
	assert.Contains(t, e.Error(), "failed to save certificate")
	assert.Contains(t, e.Error(), "storage full")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrKeyOperation_Error_AllBranches(t *testing.T) {
	inner := errors.New("timeout")
	// With KeyID
	e1 := &ErrKeyOperation{Operation: "delete", KeyID: "my-key", Err: inner}
	assert.Contains(t, e1.Error(), "delete key my-key")
	assert.Contains(t, e1.Error(), "timeout")
	assert.Equal(t, inner, e1.Unwrap())

	// Without KeyID
	e2 := &ErrKeyOperation{Operation: "generate", Err: inner}
	assert.Contains(t, e2.Error(), "failed to generate")
	assert.NotContains(t, e2.Error(), "key :")
}

func TestErrCryptoOperation_Error_AllBranches(t *testing.T) {
	inner := errors.New("HSM error")
	// With KeyID
	e1 := &ErrCryptoOperation{Operation: "signer", KeyID: "rsa-key", Err: inner}
	assert.Contains(t, e1.Error(), "signer for key rsa-key")
	assert.Contains(t, e1.Error(), "HSM error")
	assert.Equal(t, inner, e1.Unwrap())

	// Without KeyID
	e2 := &ErrCryptoOperation{Operation: "decrypter", Err: inner}
	assert.Contains(t, e2.Error(), "failed to get decrypter")
	assert.NotContains(t, e2.Error(), "key ")
}

func TestErrCAOperation_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("cert expired")
	e := &ErrCAOperation{Operation: "issue", Err: inner}
	assert.Contains(t, e.Error(), "ca: issue")
	assert.Contains(t, e.Error(), "cert expired")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrUserOperation_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("duplicate user")
	e := &ErrUserOperation{Operation: "create user", Err: inner}
	assert.Contains(t, e.Error(), "keystore: failed to create user")
	assert.Contains(t, e.Error(), "duplicate user")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrSealOperation_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("wrong key")
	e := &ErrSealOperation{Operation: "unseal", Err: inner}
	assert.Contains(t, e.Error(), "failed to unseal data")
	assert.Contains(t, e.Error(), "wrong key")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrSealBackendMismatch_ErrorAndUnwrap(t *testing.T) {
	e := &ErrSealBackendMismatch{
		SealedBy: types.BackendTypeTPM2,
		Current:  types.BackendTypeSoftware,
	}
	assert.Contains(t, e.Error(), "sealed data was created by")
	assert.Contains(t, e.Error(), string(types.BackendTypeTPM2))
	assert.Contains(t, e.Error(), string(types.BackendTypeSoftware))
	assert.ErrorIs(t, e, ErrBackendMismatch)
	assert.ErrorIs(t, e, types.ErrSealedDataAuthentication)
}

func TestErrBackendClose_ErrorAndUnwrap(t *testing.T) {
	errs := []error{errors.New("err1"), errors.New("err2")}
	e := &ErrBackendClose{Errs: errs}
	assert.Contains(t, e.Error(), "failed to close 2 backend(s)")
	unwrapped := e.Unwrap()
	assert.Len(t, unwrapped, 2)
}

func TestErrBackendCloseItem_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("connection refused")
	e := &ErrBackendCloseItem{Backend: "vault", Err: inner}
	assert.Contains(t, e.Error(), "backend vault")
	assert.Contains(t, e.Error(), "connection refused")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrPEMBlock_ErrorAndUnwrap(t *testing.T) {
	e := &ErrPEMBlock{Expected: "CERTIFICATE", Got: "RSA PRIVATE KEY"}
	assert.Contains(t, e.Error(), "expected CERTIFICATE block")
	assert.Contains(t, e.Error(), "got RSA PRIVATE KEY")
	assert.ErrorIs(t, e, ErrInvalidEncodingPEM)
}

func TestErrCertParseIndex_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("ASN.1 parse error")
	e := &ErrCertParseIndex{Index: 3, Err: inner}
	assert.Contains(t, e.Error(), "index 3")
	assert.Contains(t, e.Error(), "ASN.1 parse error")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrUnsupportedKeyType_Error(t *testing.T) {
	e := &ErrUnsupportedKeyType{KeyType: "quantum-lattice"}
	assert.Contains(t, e.Error(), "unknown key type: quantum-lattice")
}

func TestErrUnsupportedAlgorithm_Error(t *testing.T) {
	e := &ErrUnsupportedAlgorithm{Algorithm: "NTRU"}
	assert.Contains(t, e.Error(), "unknown algorithm: NTRU")
}

func TestErrUnsupportedECDSACurve_Error(t *testing.T) {
	e := &ErrUnsupportedECDSACurve{Algorithm: "ECDSA-P999"}
	assert.Contains(t, e.Error(), "unknown ECDSA curve in algorithm: ECDSA-P999")
}

func TestErrUnsupportedPrivateKeyType_Error(t *testing.T) {
	e := &ErrUnsupportedPrivateKeyType{KeyType: "*dsa.PrivateKey"}
	assert.Contains(t, e.Error(), "unsupported private key type: *dsa.PrivateKey")
}

func TestErrPublicKeyExtraction_Error(t *testing.T) {
	e := &ErrPublicKeyExtraction{Algorithm: "ML-KEM-768"}
	assert.Contains(t, e.Error(), "failed to extract public key from generated ML-KEM-768 key")
}

func TestErrCopyKeyBackend_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("backend offline")
	e := &ErrCopyKeyBackend{Role: "destination", Err: inner}
	assert.Contains(t, e.Error(), "destination backend")
	assert.Contains(t, e.Error(), "backend offline")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrUnsupportedPublicKeyAlgorithm_ErrorAndUnwrap(t *testing.T) {
	e := &ErrUnsupportedPublicKeyAlgorithm{Algorithm: x509.DSA}
	assert.Contains(t, e.Error(), "DSA")
	assert.ErrorIs(t, e, ErrUnsupportedKeyAlgorithm)
}

func TestErrUnsealBackendNotFound_ErrorAndUnwrap(t *testing.T) {
	e := &ErrUnsealBackendNotFound{BackendType: types.BackendTypeTPM2}
	assert.Contains(t, e.Error(), "no backend found for type")
	assert.Contains(t, e.Error(), string(types.BackendTypeTPM2))
	assert.ErrorIs(t, e, ErrBackendNotFound)
}

func TestErrImportExportOperation_ErrorAndUnwrap(t *testing.T) {
	inner := errors.New("key too large")
	e := &ErrImportExportOperation{Operation: "import key", Err: inner}
	assert.Contains(t, e.Error(), "failed to import key")
	assert.Contains(t, e.Error(), "key too large")
	assert.Equal(t, inner, e.Unwrap())
}

func TestErrMockKeyNotFound_ErrorAndUnwrap(t *testing.T) {
	e := &ErrMockKeyNotFound{KeyID: "test-key-123"}
	assert.Contains(t, e.Error(), "test-key-123")
	assert.ErrorIs(t, e, ErrKeyNotFound)
}

func TestErrMockCertNotFound_ErrorAndUnwrap(t *testing.T) {
	e := &ErrMockCertNotFound{KeyID: "cert-key-456"}
	assert.Contains(t, e.Error(), "cert-key-456")
	assert.ErrorIs(t, e, ErrCertNotFound)
}

func TestErrMockCertChainNotFound_ErrorAndUnwrap(t *testing.T) {
	e := &ErrMockCertChainNotFound{KeyID: "chain-key-789"}
	assert.Contains(t, e.Error(), "chain-key-789")
	assert.ErrorIs(t, e, ErrCertChainNotFound)
}

// --- ErrValidation empty Detail ---

func TestErrValidation_EmptyDetail(t *testing.T) {
	e := &ErrValidation{Sentinel: ErrInvalidKeyAttributes}
	// With empty Detail, Error() should return just the sentinel message
	assert.Equal(t, ErrInvalidKeyAttributes.Error(), e.Error())
	assert.ErrorIs(t, e, ErrInvalidKeyAttributes)
}

// --- ErrBackendLookup empty Name ---

func TestErrBackendLookup_EmptyName(t *testing.T) {
	e := &ErrBackendLookup{Sentinel: ErrBackendNotFound}
	// With empty Name, Error() should return just the sentinel message
	assert.Equal(t, ErrBackendNotFound.Error(), e.Error())
	assert.ErrorIs(t, e, ErrBackendNotFound)
}

// --- validateTenantAccess error path for attr-based wrappers ---

func TestSigner_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	_, err := Signer(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"})
	require.Error(t, err)
}

func TestDecrypter_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	_, err := Decrypter(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"})
	require.Error(t, err)
}

func TestDeleteKey_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	err := DeleteKey(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"})
	require.Error(t, err)
}

func TestCertificate_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	_, err := Certificate(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"})
	require.Error(t, err)
}

func TestSaveCertificate_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	err := SaveCertificate(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"}, nil)
	require.Error(t, err)
}

func TestDeleteCertificate_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	err := DeleteCertificate(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"})
	require.Error(t, err)
}

func TestCertificateChain_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	_, err := CertificateChain(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"})
	require.Error(t, err)
}

func TestSaveCertificateChain_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	err := SaveCertificateChain(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"}, nil)
	require.Error(t, err)
}

func TestCertificateExists_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	_, err := CertificateExists(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"})
	require.Error(t, err)
}

func TestTLSCertificate_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	_, err := TLSCertificate(context.Background(), &types.KeyAttributes{CN: "key", TenantID: "../evil"})
	require.Error(t, err)
}

// --- ValidateKeyReference error path for ByID wrappers ---

func TestSignerByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := SignerByID(context.Background(), "")
	require.Error(t, err)
}

func TestDecrypterByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := DecrypterByID(context.Background(), "")
	require.Error(t, err)
}

func TestDeleteKeyByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	err := DeleteKeyByID(context.Background(), "")
	require.Error(t, err)
}

func TestSaveCertificateByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	err := SaveCertificateByID(context.Background(), "", nil)
	require.Error(t, err)
}

func TestCertificateByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := CertificateByID(context.Background(), "")
	require.Error(t, err)
}

func TestDeleteCertificateByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	err := DeleteCertificateByID(context.Background(), "")
	require.Error(t, err)
}

// --- More validateTenantAccess coverage ---

func TestGenerateKeyWithBackend_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	_, err := GenerateKeyWithBackend(context.Background(), "software", &types.KeyAttributes{
		CN:       "key",
		TenantID: "../evil",
	})
	require.Error(t, err)
}

func TestRotateKey_EmptyKeyID_Validation(t *testing.T) {
	setupService(t)
	_, err := RotateKey(context.Background(), "")
	require.Error(t, err)
}

func TestSign_PackageFunc_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := Sign(context.Background(), "", []byte("data"), nil)
	require.Error(t, err)
}

func TestVerify_PackageFunc_EmptyKeyID(t *testing.T) {
	setupService(t)
	err := Verify(context.Background(), "", []byte("data"), []byte("sig"), nil)
	require.Error(t, err)
}

func TestSealWithBackend_InvalidBackendName(t *testing.T) {
	setupService(t)
	_, err := SealWithBackend(context.Background(), "../evil", []byte("data"), nil)
	require.Error(t, err)
}

func TestUnsealWithBackend_InvalidBackendName(t *testing.T) {
	setupService(t)
	_, err := UnsealWithBackend(context.Background(), "../evil", nil, nil)
	require.Error(t, err)
}

// --- Service.go wrapper functions with additional patterns ---

func TestSaveCertificateChainByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	err := SaveCertificateChainByID(context.Background(), "", nil)
	require.Error(t, err)
}

func TestCertificateChainByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := CertificateChainByID(context.Background(), "")
	require.Error(t, err)
}

func TestCertificateExistsByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := CertificateExistsByID(context.Background(), "")
	require.Error(t, err)
}

func TestTLSCertificateByID_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := TLSCertificateByID(context.Background(), "")
	require.Error(t, err)
}

func TestGetSymmetricKey_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := GetSymmetricKey(context.Background(), "")
	require.Error(t, err)
}

func TestGenerateSymmetricKey_InvalidTenantAccess(t *testing.T) {
	setupService(t)
	_, err := GenerateSymmetricKey(context.Background(), "software", &types.KeyAttributes{
		CN:       "key",
		TenantID: "../evil",
	})
	require.Error(t, err)
}

// --- BackendFor error path for wrapper functions ---
// These tests exercise the error from BackendFor when Backend doesn't match
// any registered backend. StoreType no longer participates in backend
// resolution (go-xkms#312) -- see TestBackendFor_InvalidStoreTypeUsesDefault
// -- so an invalid StoreType alone no longer produces this error; Backend is
// the field that does.

func TestSigner_InvalidBackendName(t *testing.T) {
	setupService(t)
	_, err := Signer(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"})
	require.Error(t, err)
}

func TestDecrypter_InvalidBackendName(t *testing.T) {
	setupService(t)
	_, err := Decrypter(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"})
	require.Error(t, err)
}

func TestDeleteKey_InvalidBackendName(t *testing.T) {
	setupService(t)
	err := DeleteKey(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"})
	require.Error(t, err)
}

func TestCertificate_InvalidBackendName(t *testing.T) {
	setupService(t)
	_, err := Certificate(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"})
	require.Error(t, err)
}

func TestSaveCertificate_InvalidBackendName(t *testing.T) {
	setupService(t)
	err := SaveCertificate(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"}, nil)
	require.Error(t, err)
}

func TestDeleteCertificate_InvalidBackendName(t *testing.T) {
	setupService(t)
	err := DeleteCertificate(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"})
	require.Error(t, err)
}

func TestCertificateChain_InvalidBackendName(t *testing.T) {
	setupService(t)
	_, err := CertificateChain(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"})
	require.Error(t, err)
}

func TestSaveCertificateChain_InvalidBackendName(t *testing.T) {
	setupService(t)
	err := SaveCertificateChain(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"}, nil)
	require.Error(t, err)
}

func TestCertificateExists_InvalidBackendName(t *testing.T) {
	setupService(t)
	_, err := CertificateExists(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"})
	require.Error(t, err)
}

func TestTLSCertificate_InvalidBackendName(t *testing.T) {
	setupService(t)
	_, err := TLSCertificate(context.Background(), &types.KeyAttributes{CN: "key", Backend: "nonexistent"})
	require.Error(t, err)
}

// --- getBackendForKID error path for ByID wrappers ---
// These test with a KID that references a nonexistent backend.

func TestSignerByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	_, err := SignerByID(context.Background(), "nonexistent:::some-key")
	require.Error(t, err)
}

func TestDecrypterByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	_, err := DecrypterByID(context.Background(), "nonexistent:::some-key")
	require.Error(t, err)
}

func TestDeleteKeyByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	err := DeleteKeyByID(context.Background(), "nonexistent:::some-key")
	require.Error(t, err)
}

func TestSaveCertificateByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	err := SaveCertificateByID(context.Background(), "nonexistent:::some-key", nil)
	require.Error(t, err)
}

func TestCertificateByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	_, err := CertificateByID(context.Background(), "nonexistent:::some-key")
	require.Error(t, err)
}

func TestDeleteCertificateByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	err := DeleteCertificateByID(context.Background(), "nonexistent:::some-key")
	require.Error(t, err)
}

func TestRotateKey_NonexistentBackend(t *testing.T) {
	setupService(t)
	_, err := RotateKey(context.Background(), "nonexistent:::some-key")
	require.Error(t, err)
}

func TestSaveCertificateChainByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	err := SaveCertificateChainByID(context.Background(), "nonexistent:::some-key", nil)
	require.Error(t, err)
}

func TestCertificateChainByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	_, err := CertificateChainByID(context.Background(), "nonexistent:::some-key")
	require.Error(t, err)
}

func TestCertificateExistsByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	_, err := CertificateExistsByID(context.Background(), "nonexistent:::some-key")
	require.Error(t, err)
}

func TestTLSCertificateByID_NonexistentBackend(t *testing.T) {
	setupService(t)
	_, err := TLSCertificateByID(context.Background(), "nonexistent:::some-key")
	require.Error(t, err)
}

func TestSign_PackageFunc_NonexistentBackend(t *testing.T) {
	setupService(t)
	_, err := Sign(context.Background(), "nonexistent:::some-key", []byte("data"), nil)
	require.Error(t, err)
}

func TestVerify_PackageFunc_NonexistentBackend(t *testing.T) {
	setupService(t)
	err := Verify(context.Background(), "nonexistent:::some-key", []byte("data"), []byte("sig"), nil)
	require.Error(t, err)
}

func TestEncrypt_PackageFunc_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := Encrypt(context.Background(), "", []byte("data"), nil)
	require.Error(t, err)
}

func TestDecrypt_PackageFunc_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := Decrypt(context.Background(), "", nil, nil)
	require.Error(t, err)
}

func TestGetImportParameters_PackageFunc_InvalidBackend(t *testing.T) {
	setupService(t)
	_, err := GetImportParameters(context.Background(), "../evil", nil, "")
	require.Error(t, err)
}

func TestWrapKey_InvalidBackend(t *testing.T) {
	setupService(t)
	_, err := WrapKey(context.Background(), "../evil", nil, nil)
	require.Error(t, err)
}

func TestUnwrapKey_InvalidBackend(t *testing.T) {
	setupService(t)
	_, err := UnwrapKey(context.Background(), "../evil", nil, nil)
	require.Error(t, err)
}

func TestImportKey_InvalidBackend(t *testing.T) {
	setupService(t)
	err := ImportKey(context.Background(), "../evil", nil, nil)
	require.Error(t, err)
}

func TestExportKey_PackageFunc_EmptyKeyID(t *testing.T) {
	setupService(t)
	_, err := ExportKey(context.Background(), "", "")
	require.Error(t, err)
}

func TestCopyKey_EmptyKeyID(t *testing.T) {
	setupService(t)
	err := CopyKey(context.Background(), "", "", nil)
	require.Error(t, err)
}
