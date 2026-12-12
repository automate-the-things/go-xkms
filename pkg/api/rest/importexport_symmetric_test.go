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

package rest

import (
	"context"
	"crypto"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/fips140"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/signing/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// mockSymmetricKey implements types.SymmetricKey for testing
type mockSymmetricKey struct {
	algorithm string
	keySize   int
	rawKey    []byte
}

func (k *mockSymmetricKey) Algorithm() string {
	return k.algorithm
}

func (k *mockSymmetricKey) KeySize() int {
	return k.keySize
}

func (k *mockSymmetricKey) Raw() ([]byte, error) {
	return k.rawKey, nil
}

// mockSymmetricEncrypter implements types.SymmetricEncrypter for testing
type mockSymmetricEncrypter struct {
	key       []byte
	algorithm string
}

func (e *mockSymmetricEncrypter) Encrypt(plaintext []byte, opts *types.EncryptOptions) (*types.EncryptedData, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	nonce := make([]byte, gcm.NonceSize())
	if opts != nil && opts.Nonce != nil {
		nonce = opts.Nonce
	} else {
		if _, err := rand.Read(nonce); err != nil {
			return nil, err
		}
	}

	var aad []byte
	if opts != nil {
		aad = opts.AdditionalData
	}

	ciphertext := gcm.Seal(nil, nonce, plaintext, aad)

	// Split ciphertext and tag (tag is last 16 bytes for GCM)
	tagSize := gcm.Overhead()
	tag := ciphertext[len(ciphertext)-tagSize:]
	ciphertextOnly := ciphertext[:len(ciphertext)-tagSize]

	return &types.EncryptedData{
		Ciphertext: ciphertextOnly,
		Nonce:      nonce,
		Tag:        tag,
		Algorithm:  e.algorithm,
	}, nil
}

func (e *mockSymmetricEncrypter) Decrypt(data *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	block, err := aes.NewCipher(e.key)
	if err != nil {
		return nil, err
	}

	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}

	var aad []byte
	if opts != nil {
		aad = opts.AdditionalData
	}

	// Combine ciphertext and tag for GCM
	ciphertext := append(data.Ciphertext, data.Tag...)

	return gcm.Open(nil, data.Nonce, ciphertext, aad)
}

// mockImportExportSymmetricBackend implements both ImportExportBackend and SymmetricBackend
type mockImportExportSymmetricBackend struct {
	mu            sync.RWMutex
	keys          map[string]crypto.PrivateKey
	symmetricKeys map[string]*mockSymmetricKey
	wrappingKey   *rsa.PrivateKey

	// Configurable error functions
	GetImportParametersFunc func(attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.ImportParameters, error)
	WrapKeyFunc             func(keyMaterial []byte, params *backend.ImportParameters) (*backend.WrappedKeyMaterial, error)
	UnwrapKeyFunc           func(wrapped *backend.WrappedKeyMaterial, params *backend.ImportParameters) ([]byte, error)
	ImportKeyFunc           func(attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error
	ExportKeyFunc           func(attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.WrappedKeyMaterial, error)
	ExportKeyToFunc         func(attrs *types.KeyAttributes, dstParams *backend.ImportParameters) (*backend.WrappedKeyMaterial, error)
	CopyKeyFunc             func(srcAttrs *types.KeyAttributes, dstAttrs *types.KeyAttributes, srcBackend, dstBackend backend.ImportExportBackend) error

	GenerateSymmetricKeyFunc func(attrs *types.KeyAttributes) (types.SymmetricKey, error)
	GetSymmetricKeyFunc      func(attrs *types.KeyAttributes) (types.SymmetricKey, error)
	SymmetricEncrypterFunc   func(attrs *types.KeyAttributes) (types.SymmetricEncrypter, error)
}

func newMockImportExportSymmetricBackend() *mockImportExportSymmetricBackend {
	wrappingKey, _ := rsa.GenerateKey(rand.Reader, 2048)
	return &mockImportExportSymmetricBackend{
		keys:          make(map[string]crypto.PrivateKey),
		symmetricKeys: make(map[string]*mockSymmetricKey),
		wrappingKey:   wrappingKey,
	}
}

// Backend interface implementation
func (m *mockImportExportSymmetricBackend) Type() types.BackendType {
	return types.BackendTypeSoftware
}

func (m *mockImportExportSymmetricBackend) Capabilities() types.Capabilities {
	return types.Capabilities{
		Keys:                true,
		HardwareBacked:      false,
		Signing:             true,
		Decryption:          true,
		KeyRotation:         true,
		SymmetricEncryption: true,
		Import:              true,
		Export:              true,
	}
}

func (m *mockImportExportSymmetricBackend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	var key crypto.PrivateKey
	var err error

	switch attrs.KeyAlgorithm {
	case x509.RSA:
		keySize := 2048
		if attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize > 0 {
			keySize = attrs.RSAAttributes.KeySize
		}
		key, err = rsa.GenerateKey(rand.Reader, keySize)
	case x509.ECDSA:
		curve := elliptic.P256()
		if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
			curve = attrs.ECCAttributes.Curve
		}
		key, err = ecdsa.GenerateKey(curve, rand.Reader)
	default:
		return nil, &errs.Message{Msg: fmt.Sprintf("unsupported algorithm: %s", attrs.KeyAlgorithm)}
	}

	if err != nil {
		return nil, err
	}

	m.keys[attrs.CN] = key
	return key, nil
}

func (m *mockImportExportSymmetricBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, ok := m.keys[attrs.CN]
	if !ok {
		return nil, &errs.Message{Msg: fmt.Sprintf("key not found: %s", attrs.CN)}
	}
	return key, nil
}

func (m *mockImportExportSymmetricBackend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	m.mu.Lock()
	defer m.mu.Unlock()

	if _, ok := m.keys[attrs.CN]; !ok {
		if _, ok := m.symmetricKeys[attrs.CN]; !ok {
			return &errs.Message{Msg: fmt.Sprintf("key not found: %s", attrs.CN)}
		}
		delete(m.symmetricKeys, attrs.CN)
		return nil
	}
	delete(m.keys, attrs.CN)
	return nil
}

func (m *mockImportExportSymmetricBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	attrs := make([]*types.KeyAttributes, 0, len(m.keys)+len(m.symmetricKeys))
	for cn := range m.keys {
		attrs = append(attrs, &types.KeyAttributes{
			CN:           cn,
			KeyType:      types.KeyTypeSigning,
			StoreType:    types.StoreSoftware,
			KeyAlgorithm: x509.RSA,
		})
	}
	for cn, key := range m.symmetricKeys {
		attrs = append(attrs, &types.KeyAttributes{
			CN:                 cn,
			KeyType:            types.KeyTypeSecret,
			StoreType:          types.StoreSoftware,
			SymmetricAlgorithm: types.SymmetricAlgorithm(key.algorithm),
		})
	}
	return attrs, nil
}

func (m *mockImportExportSymmetricBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, ok := m.keys[attrs.CN]
	if !ok {
		return nil, &errs.Message{Msg: fmt.Sprintf("key not found: %s", attrs.CN)}
	}

	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, &errs.Message{Msg: "key does not implement crypto.Signer"}
	}
	return signer, nil
}

func (m *mockImportExportSymmetricBackend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, ok := m.keys[attrs.CN]
	if !ok {
		return nil, &errs.Message{Msg: fmt.Sprintf("key not found: %s", attrs.CN)}
	}

	decrypter, ok := key.(crypto.Decrypter)
	if !ok {
		return nil, &errs.Message{Msg: "key does not implement crypto.Decrypter"}
	}
	return decrypter, nil
}

func (m *mockImportExportSymmetricBackend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	return nil
}

func (m *mockImportExportSymmetricBackend) Close() error {
	return nil
}

// ImportExportBackend interface implementation
func (m *mockImportExportSymmetricBackend) GetImportParameters(ctx context.Context, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.ImportParameters, error) {
	if m.GetImportParametersFunc != nil {
		return m.GetImportParametersFunc(attrs, algorithm)
	}

	expiresAt := time.Now().Add(24 * time.Hour)
	return &backend.ImportParameters{
		WrappingPublicKey: &m.wrappingKey.PublicKey,
		Algorithm:         algorithm,
		ImportToken:       []byte("mock-import-token"),
		ExpiresAt:         &expiresAt,
		KeySpec:           "RSA_2048",
	}, nil
}

func (m *mockImportExportSymmetricBackend) WrapKey(ctx context.Context, keyMaterial []byte, params *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	if m.WrapKeyFunc != nil {
		return m.WrapKeyFunc(keyMaterial, params)
	}

	// Simple RSA-OAEP wrapping for testing
	pubKey, ok := params.WrappingPublicKey.(*rsa.PublicKey)
	if !ok {
		return nil, &errs.Message{Msg: "wrapping public key is not RSA"}
	}

	wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, pubKey, keyMaterial, nil)
	if err != nil {
		return nil, err
	}

	return &backend.WrappedKeyMaterial{
		WrappedKey:  wrapped,
		Algorithm:   params.Algorithm,
		ImportToken: params.ImportToken,
	}, nil
}

func (m *mockImportExportSymmetricBackend) UnwrapKey(ctx context.Context, wrapped *backend.WrappedKeyMaterial, params *backend.ImportParameters) ([]byte, error) {
	if m.UnwrapKeyFunc != nil {
		return m.UnwrapKeyFunc(wrapped, params)
	}

	// Simple RSA-OAEP unwrapping for testing
	unwrapped, err := rsa.DecryptOAEP(sha256.New(), rand.Reader, m.wrappingKey, wrapped.WrappedKey, nil)
	if err != nil {
		return nil, err
	}

	return unwrapped, nil
}

func (m *mockImportExportSymmetricBackend) ImportKey(ctx context.Context, attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
	if m.ImportKeyFunc != nil {
		return m.ImportKeyFunc(attrs, wrapped)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	// For testing, we just store a placeholder key
	if attrs.SymmetricAlgorithm != "" {
		m.symmetricKeys[attrs.CN] = &mockSymmetricKey{
			algorithm: string(attrs.SymmetricAlgorithm),
			keySize:   256,
			rawKey:    make([]byte, 32),
		}
	} else {
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		m.keys[attrs.CN] = key
	}

	return nil
}

func (m *mockImportExportSymmetricBackend) ExportKey(ctx context.Context, attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.WrappedKeyMaterial, error) {
	if m.ExportKeyFunc != nil {
		return m.ExportKeyFunc(attrs, algorithm)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	// Check if key exists
	if _, ok := m.keys[attrs.CN]; !ok {
		if _, ok := m.symmetricKeys[attrs.CN]; !ok {
			return nil, &errs.Message{Msg: fmt.Sprintf("key not found: %s", attrs.CN)}
		}
	}

	// Return mock wrapped key material
	return &backend.WrappedKeyMaterial{
		WrappedKey:  []byte("mock-wrapped-key-material"),
		Algorithm:   algorithm,
		ImportToken: []byte("mock-export-token"),
	}, nil
}

// ExportKeyTo exports a key wrapped for dstParams -- the destination's own
// import parameters -- rather than a canned mock token.
func (m *mockImportExportSymmetricBackend) ExportKeyTo(ctx context.Context, attrs *types.KeyAttributes, dstParams *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
	if m.ExportKeyToFunc != nil {
		return m.ExportKeyToFunc(attrs, dstParams)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	if _, ok := m.keys[attrs.CN]; !ok {
		if _, ok := m.symmetricKeys[attrs.CN]; !ok {
			return nil, &errs.Message{Msg: fmt.Sprintf("key not found: %s", attrs.CN)}
		}
	}

	if dstParams == nil {
		return nil, &errs.Message{Msg: "destination import parameters cannot be nil"}
	}

	return &backend.WrappedKeyMaterial{
		WrappedKey:  []byte("mock-wrapped-key-material"),
		Algorithm:   dstParams.Algorithm,
		ImportToken: dstParams.ImportToken,
	}, nil
}

// ExportKeyMaterial returns the raw key material for extractable symmetric keys only.
func (m *mockImportExportSymmetricBackend) ExportKeyMaterial(ctx context.Context, attrs *types.KeyAttributes) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	key, ok := m.symmetricKeys[attrs.CN]
	if !ok {
		return nil, &errs.Message{Msg: fmt.Sprintf("symmetric key not found: %s", attrs.CN)}
	}

	return key.rawKey, nil
}

// SymmetricBackend interface implementation
func (m *mockImportExportSymmetricBackend) GenerateSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	if m.GenerateSymmetricKeyFunc != nil {
		return m.GenerateSymmetricKeyFunc(attrs)
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	keySize := 32 // AES-256 by default
	switch attrs.SymmetricAlgorithm {
	case types.SymmetricAES128GCM:
		keySize = 16
	case types.SymmetricAES192GCM:
		keySize = 24
	case types.SymmetricAES256GCM:
		keySize = 32
	}

	rawKey := make([]byte, keySize)
	if _, err := rand.Read(rawKey); err != nil {
		return nil, err
	}

	key := &mockSymmetricKey{
		algorithm: string(attrs.SymmetricAlgorithm),
		keySize:   keySize * 8,
		rawKey:    rawKey,
	}
	m.symmetricKeys[attrs.CN] = key

	return key, nil
}

func (m *mockImportExportSymmetricBackend) GetSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	if m.GetSymmetricKeyFunc != nil {
		return m.GetSymmetricKeyFunc(attrs)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	key, ok := m.symmetricKeys[attrs.CN]
	if !ok {
		return nil, &errs.Message{Msg: fmt.Sprintf("symmetric key not found: %s", attrs.CN)}
	}
	return key, nil
}

func (m *mockImportExportSymmetricBackend) SymmetricEncrypter(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	if m.SymmetricEncrypterFunc != nil {
		return m.SymmetricEncrypterFunc(attrs)
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	key, ok := m.symmetricKeys[attrs.CN]
	if !ok {
		return nil, &errs.Message{Msg: fmt.Sprintf("symmetric key not found: %s", attrs.CN)}
	}

	return &mockSymmetricEncrypter{
		key:       key.rawKey,
		algorithm: key.algorithm,
	}, nil
}

// SetKey allows tests to directly set a key in storage
func (m *mockImportExportSymmetricBackend) SetKey(keyID string, key crypto.PrivateKey) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.keys[keyID] = key
}

// SetSymmetricKey allows tests to directly set a symmetric key
func (m *mockImportExportSymmetricBackend) SetSymmetricKey(keyID string, rawKey []byte, algorithm string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.symmetricKeys[keyID] = &mockSymmetricKey{
		algorithm: algorithm,
		keySize:   len(rawKey) * 8,
		rawKey:    rawKey,
	}
}

// Verify interface compliance
var _ types.KeyProvider = (*mockImportExportSymmetricBackend)(nil)
var _ backend.ImportExportBackend = (*mockImportExportSymmetricBackend)(nil)
var _ types.SymmetricKeyProvider = (*mockImportExportSymmetricBackend)(nil)

// mockKeyStoreWithImportExport wraps the mock backend to implement xkms.Backend
type mockKeyStoreWithImportExport struct {
	backend *mockImportExportSymmetricBackend
}

func newMockKeyStoreWithImportExport() *mockKeyStoreWithImportExport {
	return &mockKeyStoreWithImportExport{
		backend: newMockImportExportSymmetricBackend(),
	}
}

func (m *mockKeyStoreWithImportExport) KeyProvider() types.KeyProvider {
	return m.backend
}

func (m *mockKeyStoreWithImportExport) CertStorage() certstore.CertificateStorageAdapter {
	return nil
}

func (m *mockKeyStoreWithImportExport) SignerStore() store.SignerStorer {
	return nil
}

// Type derives the store type from the wrapped mock backend's own
// BackendType, exactly as a real compositeBackend does.
func (m *mockKeyStoreWithImportExport) Type() types.StoreType {
	return types.ParseStoreType(string(m.backend.Type()))
}

func (m *mockKeyStoreWithImportExport) GenerateRSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	attrs.KeyAlgorithm = x509.RSA
	return m.backend.GenerateKey(ctx, attrs)
}

func (m *mockKeyStoreWithImportExport) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	attrs.KeyAlgorithm = x509.ECDSA
	return m.backend.GenerateKey(ctx, attrs)
}

func (m *mockKeyStoreWithImportExport) GenerateEd25519(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return nil, &errs.Message{Msg: "ed25519 not supported"}
}

func (m *mockKeyStoreWithImportExport) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return m.backend.GetKey(ctx, attrs)
}

func (m *mockKeyStoreWithImportExport) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	return m.backend.DeleteKey(ctx, attrs)
}

func (m *mockKeyStoreWithImportExport) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	return m.backend.ListKeys(ctx)
}

func (m *mockKeyStoreWithImportExport) RotateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	return m.backend.GenerateKey(ctx, attrs)
}

func (m *mockKeyStoreWithImportExport) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	return m.backend.Signer(ctx, attrs)
}

func (m *mockKeyStoreWithImportExport) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	return m.backend.Decrypter(ctx, attrs)
}

func (m *mockKeyStoreWithImportExport) SaveCert(_ context.Context, keyID string, cert *x509.Certificate) error {
	return nil
}

func (m *mockKeyStoreWithImportExport) GetCert(_ context.Context, keyID string) (*x509.Certificate, error) {
	return nil, &errs.Message{Msg: "cert not found"}
}

func (m *mockKeyStoreWithImportExport) DeleteCert(_ context.Context, keyID string) error {
	return nil
}

func (m *mockKeyStoreWithImportExport) ListCerts(_ context.Context) ([]string, error) {
	return nil, nil
}

func (m *mockKeyStoreWithImportExport) CertExists(_ context.Context, keyID string) (bool, error) {
	return false, nil
}

func (m *mockKeyStoreWithImportExport) SaveCertChain(_ context.Context, keyID string, chain []*x509.Certificate) error {
	return nil
}

func (m *mockKeyStoreWithImportExport) GetCertChain(_ context.Context, keyID string) ([]*x509.Certificate, error) {
	return nil, nil
}

func (m *mockKeyStoreWithImportExport) GetTLSCertificate(ctx context.Context, keyID string, attrs *types.KeyAttributes) (tls.Certificate, error) {
	return tls.Certificate{}, &errs.Message{Msg: "not implemented"}
}

func (m *mockKeyStoreWithImportExport) GetKeyByID(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	return m.backend.GetKey(ctx, &types.KeyAttributes{CN: keyID})
}

func (m *mockKeyStoreWithImportExport) GetSignerByID(ctx context.Context, keyID string) (crypto.Signer, error) {
	return m.backend.Signer(ctx, &types.KeyAttributes{CN: keyID})
}

func (m *mockKeyStoreWithImportExport) GetDecrypterByID(ctx context.Context, keyID string) (crypto.Decrypter, error) {
	return m.backend.Decrypter(ctx, &types.KeyAttributes{CN: keyID})
}

func (m *mockKeyStoreWithImportExport) Seal(ctx context.Context, data []byte, opts *types.SealOptions) (*types.SealedData, error) {
	return nil, &errs.Message{Msg: "not supported"}
}

func (m *mockKeyStoreWithImportExport) Unseal(ctx context.Context, sealed *types.SealedData, opts *types.UnsealOptions) ([]byte, error) {
	return nil, &errs.Message{Msg: "not supported"}
}

func (m *mockKeyStoreWithImportExport) CanSeal() bool {
	return false
}

func (m *mockKeyStoreWithImportExport) Close() error {
	return m.backend.Close()
}

// setupImportExportTestService sets up a test service with import/export and symmetric support
func setupImportExportTestService(t *testing.T, backendName string) *mockKeyStoreWithImportExport {
	t.Helper()
	ks := newMockKeyStoreWithImportExport()

	xkms.Reset()

	err := xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit: audittest.Discard{},
		Backends: map[string]xkms.Backend{
			backendName: ks,
		},
		DefaultBackend: backendName,
	})
	require.NoError(t, err)

	t.Cleanup(func() {
		xkms.Reset()
	})

	return ks
}

// ============================================================================
// Tests for EncryptHandler success path
// ============================================================================

func TestEncryptHandler_SymmetricSuccessPath(t *testing.T) {
	t.Run("encrypts data with symmetric key successfully", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		// Create a symmetric key
		rawKey := make([]byte, 32) // AES-256
		_, err := rand.Read(rawKey)
		require.NoError(t, err)

		ks.backend.SetSymmetricKey("sym-key", rawKey, string(types.SymmetricAES256GCM))

		router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt", ctx.EncryptHandler)

		body := `{"plaintext": "dGVzdCBwbGFpbnRleHQ="}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/sym-key/encrypt?backend=test-backend", strings.NewReader(body))
		w := httptest.NewRecorder()

		router.ServeHTTP(w, req)

		if fips140.Enforced() {
			// mockSymmetricEncrypter (above) builds its AES-GCM AEAD with
			// cipher.NewGCM directly -- the arbitrary-IV constructor --
			// rather than routing through pkg/crypto/aead.
			// NewGCMForFreshEncrypt the way the real symmetric backend
			// does, so it cannot produce a ciphertext at all under
			// GODEBUG=fips140=only. This is a fidelity gap in the mock,
			// not in EncryptHandler, which the real backend's own FIPS
			// coverage (pkg/keyprovider/symmetric) already exercises.
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			return
		}

		assert.Equal(t, http.StatusOK, w.Code)

		var resp EncryptResponse
		err = json.NewDecoder(w.Body).Decode(&resp)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.Ciphertext)
		assert.NotEmpty(t, resp.Nonce)
		assert.NotEmpty(t, resp.Tag)
	})

	t.Run("encrypts data with additional data", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		rawKey := make([]byte, 32)
		_, err := rand.Read(rawKey)
		require.NoError(t, err)

		ks.backend.SetSymmetricKey("sym-key-aad", rawKey, string(types.SymmetricAES256GCM))

		router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt", ctx.EncryptHandler)

		body := `{"plaintext": "dGVzdA==", "additional_data": "YXNzb2NpYXRlZCBkYXRh"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/sym-key-aad/encrypt?backend=test-backend", strings.NewReader(body))
		w := httptest.NewRecorder()

		router.ServeHTTP(w, req)

		if fips140.Enforced() {
			// See the identical guard in the subtest above.
			assert.Equal(t, http.StatusInternalServerError, w.Code)
			return
		}

		assert.Equal(t, http.StatusOK, w.Code)
	})
}

func TestEncryptHandler_SymmetricEncrypterError(t *testing.T) {
	t.Run("returns error when encrypter fails", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		rawKey := make([]byte, 32)
		_, _ = rand.Read(rawKey)
		ks.backend.SetSymmetricKey("sym-key-error", rawKey, string(types.SymmetricAES256GCM))

		ks.backend.SymmetricEncrypterFunc = func(attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
			return nil, &errs.Message{Msg: "encrypter error"}
		}

		router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/encrypt", ctx.EncryptHandler)

		body := `{"plaintext": "dGVzdA=="}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/sym-key-error/encrypt?backend=test-backend", strings.NewReader(body))
		w := httptest.NewRecorder()

		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

// ============================================================================
// Tests for GetImportParametersHandler success path
// ============================================================================

func TestGetImportParametersHandler_ImportExportSuccessPath(t *testing.T) {
	t.Run("returns import parameters successfully", func(t *testing.T) {
		setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		body := `{"backend": "test-backend", "key_id": "test-key", "key_type": "rsa", "algorithm": "RSAES_OAEP_SHA_256"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/import-params", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.GetImportParametersHandler(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var resp GetImportParametersResponse
		err := json.NewDecoder(w.Body).Decode(&resp)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.WrappingPublicKeyPEM)
		assert.Equal(t, "RSAES_OAEP_SHA_256", resp.Algorithm)
		assert.NotEmpty(t, resp.ImportToken)
		assert.NotEmpty(t, resp.ExpiresAt)
	})
}

func TestGetImportParametersHandler_ImportExportError(t *testing.T) {
	t.Run("returns error when GetImportParameters fails", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		ks.backend.GetImportParametersFunc = func(attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.ImportParameters, error) {
			return nil, &errs.Message{Msg: "get import parameters failed"}
		}

		body := `{"backend": "test-backend", "key_id": "test-key", "key_type": "rsa", "algorithm": "RSAES_OAEP_SHA_256"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/import-params", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.GetImportParametersHandler(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

// ============================================================================
// Tests for WrapKeyHandler success path
// ============================================================================

func TestWrapKeyHandler_ImportExportSuccessPath(t *testing.T) {
	t.Run("wraps key material successfully", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		// Get wrapping public key PEM
		wrappingKeyPEM := getWrappingPublicKeyPEM(t, ks.backend.wrappingKey)

		keyMaterial := "dGVzdCBrZXkgbWF0ZXJpYWw=" // base64 encoded
		body := fmt.Sprintf(`{"backend": "test-backend", "key_material": "%s", "wrapping_public_key_pem": %q, "algorithm": "RSAES_OAEP_SHA_256"}`, keyMaterial, wrappingKeyPEM)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/wrap", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.WrapKeyHandler(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var resp WrapKeyResponse
		err := json.NewDecoder(w.Body).Decode(&resp)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.WrappedKey)
		assert.Equal(t, "RSAES_OAEP_SHA_256", resp.Algorithm)
	})
}

func TestWrapKeyHandler_ImportExportError(t *testing.T) {
	t.Run("returns error when WrapKey fails", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		ks.backend.WrapKeyFunc = func(keyMaterial []byte, params *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
			return nil, &errs.Message{Msg: "wrap key failed"}
		}

		wrappingKeyPEM := getWrappingPublicKeyPEM(t, ks.backend.wrappingKey)

		body := fmt.Sprintf(`{"backend": "test-backend", "key_material": "dGVzdA==", "wrapping_public_key_pem": %q, "algorithm": "RSAES_OAEP_SHA_256"}`, wrappingKeyPEM)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/wrap", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.WrapKeyHandler(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

// ============================================================================
// Tests for UnwrapKeyHandler success path
// ============================================================================

func TestUnwrapKeyHandler_ImportExportSuccessPath(t *testing.T) {
	t.Run("unwraps key material successfully", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		// First wrap some key material
		keyMaterial := []byte("test key material")
		wrapped, err := rsa.EncryptOAEP(sha256.New(), rand.Reader, &ks.backend.wrappingKey.PublicKey, keyMaterial, nil)
		require.NoError(t, err)

		wrappingKeyPEM := getWrappingPublicKeyPEM(t, ks.backend.wrappingKey)

		body := fmt.Sprintf(`{"backend": "test-backend", "wrapped_key": "%s", "wrapping_public_key_pem": %q, "algorithm": "RSAES_OAEP_SHA_256"}`,
			base64.StdEncoding.EncodeToString(wrapped), wrappingKeyPEM)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/unwrap", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.UnwrapKeyHandler(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var resp UnwrapKeyResponse
		err = json.NewDecoder(w.Body).Decode(&resp)
		require.NoError(t, err)
		assert.NotEmpty(t, resp.KeyMaterial)
	})
}

func TestUnwrapKeyHandler_ImportExportError(t *testing.T) {
	t.Run("returns error when UnwrapKey fails", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		ks.backend.UnwrapKeyFunc = func(wrapped *backend.WrappedKeyMaterial, params *backend.ImportParameters) ([]byte, error) {
			return nil, &errs.Message{Msg: "unwrap key failed"}
		}

		wrappingKeyPEM := getWrappingPublicKeyPEM(t, ks.backend.wrappingKey)

		body := fmt.Sprintf(`{"backend": "test-backend", "wrapped_key": "dGVzdA==", "wrapping_public_key_pem": %q, "algorithm": "RSAES_OAEP_SHA_256"}`, wrappingKeyPEM)
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/unwrap", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.UnwrapKeyHandler(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

// ============================================================================
// Tests for ImportKeyHandler success path
// ============================================================================

func TestImportKeyHandler_ImportExportSuccessPath(t *testing.T) {
	t.Run("imports key successfully", func(t *testing.T) {
		setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		body := `{"backend": "test-backend", "key_id": "imported-key", "key_type": "rsa", "wrapped_key": "dGVzdA==", "algorithm": "RSAES_OAEP_SHA_256"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/import", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.ImportKeyHandler(w, req)

		assert.Equal(t, http.StatusCreated, w.Code)

		var resp ImportKeyResponse
		err := json.NewDecoder(w.Body).Decode(&resp)
		require.NoError(t, err)
		assert.True(t, resp.Success)
		assert.Equal(t, "imported-key", resp.KeyID)
		assert.Contains(t, resp.Message, "imported successfully")
	})

	t.Run("imports symmetric key successfully", func(t *testing.T) {
		setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		body := `{"backend": "test-backend", "key_id": "imported-sym-key", "key_type": "symmetric", "wrapped_key": "dGVzdA==", "algorithm": "RSAES_OAEP_SHA_256"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/import", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.ImportKeyHandler(w, req)

		assert.Equal(t, http.StatusCreated, w.Code)
	})
}

func TestImportKeyHandler_ImportExportError(t *testing.T) {
	t.Run("returns error when ImportKey fails", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		ks.backend.ImportKeyFunc = func(attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
			return &errs.Message{Msg: "import key failed"}
		}

		body := `{"backend": "test-backend", "key_id": "import-error-key", "key_type": "rsa", "wrapped_key": "dGVzdA==", "algorithm": "RSAES_OAEP_SHA_256"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/import", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.ImportKeyHandler(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

// ============================================================================
// Tests for ExportKeyHandler success path
// ============================================================================

func TestExportKeyHandler_ImportExportSuccessPath(t *testing.T) {
	t.Run("exports key successfully", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		// Create a key to export
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		ks.backend.SetKey("export-key", key)

		router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/export", ctx.ExportKeyHandler)

		body := `{"algorithm": "RSAES_OAEP_SHA_256"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/export-key/export?backend=test-backend", strings.NewReader(body))
		w := httptest.NewRecorder()

		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var resp ExportKeyResponse
		err := json.NewDecoder(w.Body).Decode(&resp)
		require.NoError(t, err)
		assert.Equal(t, "export-key", resp.KeyID)
		assert.NotEmpty(t, resp.WrappedKey)
		assert.Equal(t, "RSAES_OAEP_SHA_256", resp.Algorithm)
	})
}

func TestExportKeyHandler_ImportExportError(t *testing.T) {
	t.Run("returns error when ExportKey fails", func(t *testing.T) {
		ks := setupImportExportTestService(t, "test-backend")
		ctx := newTestHandlerContext()

		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		ks.backend.SetKey("export-error-key", key)

		ks.backend.ExportKeyFunc = func(attrs *types.KeyAttributes, algorithm backend.WrappingAlgorithm) (*backend.WrappedKeyMaterial, error) {
			return nil, &errs.Message{Msg: "export key failed"}
		}

		router := createRouterWithHandler(http.MethodPost, "/api/v1/keys/{id}/export", ctx.ExportKeyHandler)

		body := `{"algorithm": "RSAES_OAEP_SHA_256"}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/export-error-key/export?backend=test-backend", strings.NewReader(body))
		w := httptest.NewRecorder()

		router.ServeHTTP(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

// ============================================================================
// Tests for CopyKeyHandler success path
// ============================================================================

func TestCopyKeyHandler_ImportExportSuccessPath(t *testing.T) {
	t.Run("copies key successfully between backends", func(t *testing.T) {
		// Setup two backends
		srcKs := newMockKeyStoreWithImportExport()
		dstKs := newMockKeyStoreWithImportExport()

		xkms.Reset()

		err := xkms.Initialize(&xkms.ServiceConfig{
			KeyUseAudit: audittest.Discard{},
			Backends: map[string]xkms.Backend{
				"src-backend": srcKs,
				"dst-backend": dstKs,
			},
			DefaultBackend: "src-backend",
		})
		require.NoError(t, err)

		t.Cleanup(func() {
			xkms.Reset()
		})

		// Create a key in source backend
		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		srcKs.backend.SetKey("source-key", key)

		ctx := newTestHandlerContext()

		body := `{
			"source_backend": "src-backend",
			"source_key_id": "source-key",
			"dest_backend": "dst-backend",
			"dest_key_id": "dest-key",
			"algorithm": "RSAES_OAEP_SHA_256"
		}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/copy", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.CopyKeyHandler(w, req)

		assert.Equal(t, http.StatusOK, w.Code)

		var resp CopyKeyResponse
		err = json.NewDecoder(w.Body).Decode(&resp)
		require.NoError(t, err)
		assert.True(t, resp.Success)
		assert.Contains(t, resp.Message, "copied successfully")
	})
}

func TestCopyKeyHandler_SourceKeyNotFoundError(t *testing.T) {
	t.Run("returns error when source key not found", func(t *testing.T) {
		srcKs := newMockKeyStoreWithImportExport()
		dstKs := newMockKeyStoreWithImportExport()

		xkms.Reset()

		err := xkms.Initialize(&xkms.ServiceConfig{
			KeyUseAudit: audittest.Discard{},
			Backends: map[string]xkms.Backend{
				"src-backend": srcKs,
				"dst-backend": dstKs,
			},
			DefaultBackend: "src-backend",
		})
		require.NoError(t, err)

		t.Cleanup(func() {
			xkms.Reset()
		})

		ctx := newTestHandlerContext()

		body := `{
			"source_backend": "src-backend",
			"source_key_id": "nonexistent-key",
			"dest_backend": "dst-backend",
			"dest_key_id": "dest-key",
			"algorithm": "RSAES_OAEP_SHA_256"
		}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/copy", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.CopyKeyHandler(w, req)

		assert.Equal(t, http.StatusNotFound, w.Code)
	})
}

func TestCopyKeyHandler_ExportError(t *testing.T) {
	t.Run("returns error when export fails during copy", func(t *testing.T) {
		srcKs := newMockKeyStoreWithImportExport()
		dstKs := newMockKeyStoreWithImportExport()

		xkms.Reset()

		err := xkms.Initialize(&xkms.ServiceConfig{
			KeyUseAudit: audittest.Discard{},
			Backends: map[string]xkms.Backend{
				"src-backend": srcKs,
				"dst-backend": dstKs,
			},
			DefaultBackend: "src-backend",
		})
		require.NoError(t, err)

		t.Cleanup(func() {
			xkms.Reset()
		})

		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		srcKs.backend.SetKey("source-key", key)

		// The copy wraps the source's material for the destination's own
		// import parameters, so the export step it can fail in is
		// ExportKeyTo (go-xkms#154, go-xkms#1218).
		srcKs.backend.ExportKeyToFunc = func(attrs *types.KeyAttributes, dstParams *backend.ImportParameters) (*backend.WrappedKeyMaterial, error) {
			return nil, &errs.Message{Msg: "export key failed during copy"}
		}

		ctx := newTestHandlerContext()

		body := `{
			"source_backend": "src-backend",
			"source_key_id": "source-key",
			"dest_backend": "dst-backend",
			"dest_key_id": "dest-key",
			"algorithm": "RSAES_OAEP_SHA_256"
		}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/copy", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.CopyKeyHandler(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
		// A 500's text is withheld from the client and logged (go-xkms#1118).
		assert.NotContains(t, w.Body.String(), "export key failed during copy")
		assert.Contains(t, w.Body.String(), ErrInternalError.Error())
	})
}

func TestCopyKeyHandler_ImportError(t *testing.T) {
	t.Run("returns error when ImportKey fails", func(t *testing.T) {
		srcKs := newMockKeyStoreWithImportExport()
		dstKs := newMockKeyStoreWithImportExport()

		xkms.Reset()

		err := xkms.Initialize(&xkms.ServiceConfig{
			KeyUseAudit: audittest.Discard{},
			Backends: map[string]xkms.Backend{
				"src-backend": srcKs,
				"dst-backend": dstKs,
			},
			DefaultBackend: "src-backend",
		})
		require.NoError(t, err)

		t.Cleanup(func() {
			xkms.Reset()
		})

		key, _ := rsa.GenerateKey(rand.Reader, 2048)
		srcKs.backend.SetKey("source-key", key)

		dstKs.backend.ImportKeyFunc = func(attrs *types.KeyAttributes, wrapped *backend.WrappedKeyMaterial) error {
			return &errs.Message{Msg: "import key failed during copy"}
		}

		ctx := newTestHandlerContext()

		body := `{
			"source_backend": "src-backend",
			"source_key_id": "source-key",
			"dest_backend": "dst-backend",
			"dest_key_id": "dest-key",
			"algorithm": "RSAES_OAEP_SHA_256"
		}`
		req := httptest.NewRequest(http.MethodPost, "/api/v1/keys/copy", strings.NewReader(body))
		w := httptest.NewRecorder()

		ctx.CopyKeyHandler(w, req)

		assert.Equal(t, http.StatusInternalServerError, w.Code)
	})
}

// ============================================================================
// Helper functions
// ============================================================================

func getWrappingPublicKeyPEM(t *testing.T, privateKey *rsa.PrivateKey) string {
	t.Helper()
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(&privateKey.PublicKey)
	require.NoError(t, err)

	pemBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyBytes,
	}
	return string(pem.EncodeToMemory(pemBlock))
}
