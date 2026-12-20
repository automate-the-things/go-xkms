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

//go:build azurekv

package azurekv

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"sync"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azsecrets"
)

// MockKeyVaultClient is a mock implementation of the KeyVaultClient interface for testing.
type MockKeyVaultClient struct {
	keys       map[string]*mockKey
	mu         sync.RWMutex
	createErr  error
	getErr     error
	deleteErr  error
	signErr    error
	decryptErr error
	rotateErr  error
	// updateErr, when set, fails every UpdateKey.
	updateErr error

	// createCalls counts CreateKey invocations per key name, so tests can
	// assert a KEK is created exactly once and reused on later calls
	// (go-xkms#1342).
	createCalls map[string]int

	// lastImportName and lastImportParams record the most recent ImportKey
	// call's arguments, so tests can assert exactly what was sent to Azure
	// Key Vault -- in particular, that key_hsm (T) carries the wrapped blob
	// and HSM is true, and that no plaintext key component (N, D, X, Y,
	// ...) is ever set (go-xkms#1342).
	lastImportName   string
	lastImportParams azkeys.ImportKeyParameters
}

// mockKey represents a stored key with its properties.
type mockKey struct {
	name       string
	keyType    azkeys.KeyType
	curve      *azkeys.CurveName
	keySize    *int32
	publicKey  crypto.PublicKey
	privateKey crypto.PrivateKey
	enabled    bool
	version    string
	// tags are the tags the key was created or imported with.
	tags map[string]*string
	// versions stores all key versions (version -> key pair)
	// This is needed to verify signatures created with old versions after rotation
	versions map[string]*keyVersion
}

type keyVersion struct {
	publicKey  crypto.PublicKey
	privateKey crypto.PrivateKey
	// tags are this version's tags once it is no longer the current one:
	// Key Vault tags belong to a key version (the current version's are
	// mockKey.tags).
	tags map[string]*string
}

// NewMockKeyVaultClient creates a new mock Azure Key Vault client for testing.
// mockObjectName answers a key or secret name longer than Key Vault allows
// as the service does, with a 400, so a test sees a name the service would
// refuse.
func mockObjectName(name string) error {
	if len(name) > maxVaultObjectName {
		return &azcore.ResponseError{StatusCode: http.StatusBadRequest, ErrorCode: "BadParameter"}
	}
	return nil
}

func NewMockKeyVaultClient() *MockKeyVaultClient {
	return &MockKeyVaultClient{
		keys:        make(map[string]*mockKey),
		createCalls: make(map[string]int),
	}
}

// CreateKeyCallCount reports how many times CreateKey has been called for
// name, letting tests assert a key (such as the BYOK key-encryption key) is
// created exactly once and reused on subsequent calls.
func (m *MockKeyVaultClient) CreateKeyCallCount(name string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.createCalls[name]
}

// TotalCreateKeyCalls reports how many times CreateKey has been called for
// any name, so a test can assert no key was created under any vault name.
func (m *MockKeyVaultClient) TotalCreateKeyCalls() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	total := 0
	for _, n := range m.createCalls {
		total += n
	}
	return total
}

// LastImportKey returns the key name and JSON Web Key from the most recent
// ImportKey call, letting tests assert exactly what was sent to Azure Key
// Vault without reaching into the mock's internal placeholder key state.
func (m *MockKeyVaultClient) LastImportKey() (string, azkeys.ImportKeyParameters) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.lastImportName, m.lastImportParams
}

// SetCreateError sets an error to be returned by CreateKey operations.
func (m *MockKeyVaultClient) SetCreateError(err error) {
	m.createErr = err
}

// SetGetError sets an error to be returned by GetKey operations.
func (m *MockKeyVaultClient) SetGetError(err error) {
	m.getErr = err
}

// SetKeyEnabled marks the asymmetric key name enabled or disabled, as an
// operator does in Key Vault; GetKey reports it. It reports whether the key
// exists.
func (m *MockKeyVaultClient) SetKeyEnabled(name string, enabled bool) bool {
	m.mu.Lock()
	defer m.mu.Unlock()
	mock, ok := m.keys[name]
	if ok {
		mock.enabled = enabled
	}
	return ok
}

// SetDeleteError sets an error to be returned by DeleteKey operations.
func (m *MockKeyVaultClient) SetDeleteError(err error) {
	m.deleteErr = err
}

// SetSignError sets an error to be returned by Sign operations.
func (m *MockKeyVaultClient) SetSignError(err error) {
	m.signErr = err
}

// SetDecryptError sets an error to be returned by Decrypt operations.
func (m *MockKeyVaultClient) SetDecryptError(err error) {
	m.decryptErr = err
}

// SetRotateError sets an error to be returned by RotateKey operations.
func (m *MockKeyVaultClient) SetRotateError(err error) {
	m.rotateErr = err
}

// SetUpdateError makes every UpdateKey fail with err (nil clears it).
func (m *MockKeyVaultClient) SetUpdateError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.updateErr = err
}

// CreateKey creates a new key in the mock vault.
func (m *MockKeyVaultClient) CreateKey(ctx context.Context, name string, params azkeys.CreateKeyParameters, options *azkeys.CreateKeyOptions) (azkeys.CreateKeyResponse, error) {
	if m.createErr != nil {
		return azkeys.CreateKeyResponse{}, m.createErr
	}
	if err := mockObjectName(name); err != nil {
		return azkeys.CreateKeyResponse{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.createCalls[name]++

	// Check if key already exists
	if _, exists := m.keys[name]; exists {
		return azkeys.CreateKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("key already exists: %s", name)}
	}

	// Create the key based on type
	mock := &mockKey{
		name:     name,
		keyType:  *params.Kty,
		enabled:  true,
		version:  "1",
		tags:     params.Tags,
		versions: make(map[string]*keyVersion),
	}

	var err error
	switch *params.Kty {
	case azkeys.KeyTypeRSA, azkeys.KeyTypeRSAHSM:
		keySize := int32(2048)
		if params.KeySize != nil {
			keySize = *params.KeySize
		}
		mock.keySize = &keySize
		mock.privateKey, err = rsa.GenerateKey(rand.Reader, int(keySize))
		if err != nil {
			return azkeys.CreateKeyResponse{}, err
		}
		mock.publicKey = &mock.privateKey.(*rsa.PrivateKey).PublicKey
		// Store the initial version
		mock.versions["1"] = &keyVersion{
			publicKey:  mock.publicKey,
			privateKey: mock.privateKey,
		}

	case azkeys.KeyTypeEC, azkeys.KeyTypeECHSM:
		var curve elliptic.Curve
		if params.Curve != nil {
			mock.curve = params.Curve
			switch *params.Curve {
			case azkeys.CurveNameP256:
				curve = elliptic.P256()
			case azkeys.CurveNameP384:
				curve = elliptic.P384()
			case azkeys.CurveNameP521:
				curve = elliptic.P521()
			default:
				return azkeys.CreateKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("unsupported curve: %v", *params.Curve)}
			}
		} else {
			// Default to P-256
			curve = elliptic.P256()
			p256 := azkeys.CurveNameP256
			mock.curve = &p256
		}

		mock.privateKey, err = ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return azkeys.CreateKeyResponse{}, err
		}
		mock.publicKey = &mock.privateKey.(*ecdsa.PrivateKey).PublicKey
		// Store the initial version
		mock.versions["1"] = &keyVersion{
			publicKey:  mock.publicKey,
			privateKey: mock.privateKey,
		}

	case azkeys.KeyTypeOct, azkeys.KeyTypeOctHSM:
		// Symmetric key (octet sequence)
		keySize := int32(256) // Default to 256 bits (AES-256)
		if params.KeySize != nil {
			keySize = *params.KeySize
		}
		mock.keySize = &keySize
		// For symmetric keys, we store random bytes as the "private key"
		// The key size is in bits, convert to bytes
		secretBytes := make([]byte, keySize/8)
		if _, err := rand.Read(secretBytes); err != nil {
			return azkeys.CreateKeyResponse{}, err
		}
		mock.privateKey = secretBytes
		// Symmetric keys do not have a public key component
		mock.publicKey = nil

	default:
		return azkeys.CreateKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("unsupported key type: %v", *params.Kty)}

	}

	m.keys[name] = mock

	// Build response
	keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", name, mock.version))
	enabled := true

	response := azkeys.CreateKeyResponse{
		KeyBundle: azkeys.KeyBundle{
			Key: &azkeys.JSONWebKey{
				KID: &keyID,
				Kty: params.Kty,
				Crv: mock.curve,
			},
			Attributes: &azkeys.KeyAttributes{
				Enabled: &enabled,
			},
		},
	}

	return response, nil
}

// GetKey retrieves a key from the mock vault. When version is non-empty, the
// response reports that specific version's public key and KID instead of
// the current one, mirroring how Azure Key Vault serves historical versions
// so tests can verify a Signer/Decrypter stays pinned across a rotation.
func (m *MockKeyVaultClient) GetKey(ctx context.Context, name, version string, options *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	if m.getErr != nil {
		return azkeys.GetKeyResponse{}, m.getErr
	}

	if err := mockObjectName(name); err != nil {
		return azkeys.GetKeyResponse{}, err
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	mock, exists := m.keys[name]
	if !exists {
		// Key Vault answers a lookup of a missing key with a 404.
		return azkeys.GetKeyResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "KeyNotFound"}
	}

	resolvedVersion := mock.version
	publicKey := mock.publicKey
	tags := mock.tags
	if version != "" && version != mock.version {
		ver, ok := mock.versions[version]
		if !ok {
			return azkeys.GetKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("key version not found: %s/%s", name, version)}
		}
		resolvedVersion = version
		publicKey = ver.publicKey
		tags = ver.tags
	}

	// For symmetric keys, we skip public key encoding (oct keys have no public component)
	// Return the response with the key ID and type information
	if publicKey == nil {
		// This is a symmetric key - build response without public key bytes
		keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", name, resolvedVersion))
		enabled := true
		return azkeys.GetKeyResponse{
			KeyBundle: azkeys.KeyBundle{
				Key: &azkeys.JSONWebKey{
					KID: &keyID,
					Kty: &mock.keyType,
				},
				Attributes: &azkeys.KeyAttributes{
					Enabled: &enabled,
				},
				Tags: tags,
			},
		}, nil
	}

	// Encode public key to PKIX format (simplified for mock)
	var pubKeyBytes []byte
	var err error

	switch pub := publicKey.(type) {
	case *rsa.PublicKey:
		pubKeyBytes, err = x509.MarshalPKIXPublicKey(pub)
	case *ecdsa.PublicKey:
		pubKeyBytes, err = x509.MarshalPKIXPublicKey(pub)
	default:
		return azkeys.GetKeyResponse{}, &errs.Message{Msg: "unsupported public key type"}
	}

	if err != nil {
		return azkeys.GetKeyResponse{}, err
	}

	// Build response
	keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", name, resolvedVersion))
	enabled := mock.enabled

	response := azkeys.GetKeyResponse{
		KeyBundle: azkeys.KeyBundle{
			Key: &azkeys.JSONWebKey{
				KID: &keyID,
				Kty: &mock.keyType,
				Crv: mock.curve,
				N:   pubKeyBytes, // Simplified - stores PKIX bytes instead of proper JWK encoding
			},
			Attributes: &azkeys.KeyAttributes{
				Enabled: &enabled,
			},
			Tags: tags,
		},
	}

	return response, nil
}

// DeleteKey deletes a key from the mock vault.
func (m *MockKeyVaultClient) DeleteKey(ctx context.Context, name string, options *azkeys.DeleteKeyOptions) (azkeys.DeleteKeyResponse, error) {
	if m.deleteErr != nil {
		return azkeys.DeleteKeyResponse{}, m.deleteErr
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	mock, exists := m.keys[name]
	if !exists {
		// Key Vault answers a delete of a missing key with a 404.
		return azkeys.DeleteKeyResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "KeyNotFound"}
	}

	delete(m.keys, name)

	// Build response
	keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", name, mock.version))
	enabled := true
	response := azkeys.DeleteKeyResponse{
		DeletedKey: azkeys.DeletedKey{
			Key: &azkeys.JSONWebKey{
				KID: &keyID,
				Kty: &mock.keyType,
			},
			Attributes: &azkeys.KeyAttributes{
				Enabled: &enabled,
			},
		},
	}

	return response, nil
}

// Sign signs a digest using a key from the mock vault. When keyVersion is
// non-empty, signing uses that specific version's private key instead of
// the current one, mirroring how Azure Key Vault serves historical versions
// so tests can verify a Signer stays pinned across a rotation.
func (m *MockKeyVaultClient) Sign(ctx context.Context, keyName, keyVersion string, params azkeys.SignParameters, options *azkeys.SignOptions) (azkeys.SignResponse, error) {
	if m.signErr != nil {
		return azkeys.SignResponse{}, m.signErr
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	mock, exists := m.keys[keyName]
	if !exists {
		return azkeys.SignResponse{}, &errs.Message{Msg: fmt.Sprintf("key not found: %s", keyName)}
	}

	signingKey := mock.privateKey
	if keyVersion != "" {
		ver, ok := mock.versions[keyVersion]
		if !ok {
			return azkeys.SignResponse{}, &errs.Message{Msg: fmt.Sprintf("key version not found: %s/%s", keyName, keyVersion)}
		}
		signingKey = ver.privateKey
	}

	// Perform signing based on key type
	var signature []byte
	var err error

	switch priv := signingKey.(type) {
	case *rsa.PrivateKey:
		// Determine hash algorithm from digest size
		var hashType crypto.Hash
		switch len(params.Value) {
		case 32: // SHA-256
			hashType = crypto.SHA256
		case 48: // SHA-384
			hashType = crypto.SHA384
		case 64: // SHA-512
			hashType = crypto.SHA512
		default:
			return azkeys.SignResponse{}, &errs.Message{Msg: fmt.Sprintf("unsupported hash size: %d bytes", len(params.Value))}
		}

		// Check if PSS algorithm is requested
		if params.Algorithm != nil {
			switch *params.Algorithm {
			case azkeys.SignatureAlgorithmPS256, azkeys.SignatureAlgorithmPS384, azkeys.SignatureAlgorithmPS512:
				// Use RSA-PSS signing
				pssOpts := &rsa.PSSOptions{
					SaltLength: rsa.PSSSaltLengthAuto,
					Hash:       hashType,
				}
				signature, err = rsa.SignPSS(rand.Reader, priv, hashType, params.Value, pssOpts)
			default:
				// Use PKCS1v15 signing (RS256, RS384, RS512)
				signature, err = rsa.SignPKCS1v15(rand.Reader, priv, hashType, params.Value)
			}
		} else {
			// Default to PKCS1v15 signing
			signature, err = rsa.SignPKCS1v15(rand.Reader, priv, hashType, params.Value)
		}
	case *ecdsa.PrivateKey:
		// For ECDSA, use ASN.1 DER encoding
		r, s, signErr := ecdsa.Sign(rand.Reader, priv, params.Value)
		if signErr != nil {
			err = signErr
		} else {
			// Encode signature in ASN.1 DER format
			signature, err = encodeECDSASignature(r, s)
		}
	default:
		return azkeys.SignResponse{}, &errs.Message{Msg: "unsupported private key type"}
	}

	if err != nil {
		return azkeys.SignResponse{}, err
	}

	keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", keyName, mock.version))
	response := azkeys.SignResponse{
		KeyOperationResult: azkeys.KeyOperationResult{
			KID:    &keyID,
			Result: signature,
		},
	}

	return response, nil
}

// Verify verifies a signature using a key from the mock vault.
func (m *MockKeyVaultClient) Verify(ctx context.Context, keyName, keyVersion string, params azkeys.VerifyParameters, options *azkeys.VerifyOptions) (azkeys.VerifyResponse, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	mock, exists := m.keys[keyName]
	if !exists {
		return azkeys.VerifyResponse{}, &errs.Message{Msg: fmt.Sprintf("key not found: %s", keyName)}
	}

	// If a specific version is requested, use only that version
	// If no version is specified (empty string), try all versions (most recent first)
	var publicKeysToTry []crypto.PublicKey
	if keyVersion != "" {
		// Use specific version
		if mock.versions != nil {
			if ver, ok := mock.versions[keyVersion]; ok {
				publicKeysToTry = []crypto.PublicKey{ver.publicKey}
			}
		}
		if len(publicKeysToTry) == 0 {
			// Fallback to current if version not found
			publicKeysToTry = []crypto.PublicKey{mock.publicKey}
		}
	} else {
		// No version specified - try current version first, then all other versions
		// This allows verification of signatures created with old versions
		publicKeysToTry = []crypto.PublicKey{mock.publicKey}
		if mock.versions != nil {
			for _, ver := range mock.versions {
				// Skip if it's the same as current (already added)
				if ver.publicKey != mock.publicKey {
					publicKeysToTry = append(publicKeysToTry, ver.publicKey)
				}
			}
		}
	}

	// Try to verify with each public key
	var valid bool
	for _, pubKey := range publicKeysToTry {
		switch pub := pubKey.(type) {
		case *rsa.PublicKey:
			// Determine hash algorithm from digest size
			var hashType crypto.Hash
			switch len(params.Digest) {
			case 32: // SHA-256
				hashType = crypto.SHA256
			case 48: // SHA-384
				hashType = crypto.SHA384
			case 64: // SHA-512
				hashType = crypto.SHA512
			default:
				return azkeys.VerifyResponse{}, &errs.Message{Msg: fmt.Sprintf("unsupported hash size: %d bytes", len(params.Digest))}
			}

			// Check if PSS algorithm is requested
			var err error
			if params.Algorithm != nil {
				switch *params.Algorithm {
				case azkeys.SignatureAlgorithmPS256, azkeys.SignatureAlgorithmPS384, azkeys.SignatureAlgorithmPS512:
					// Use RSA-PSS verification
					pssOpts := &rsa.PSSOptions{
						SaltLength: rsa.PSSSaltLengthAuto,
						Hash:       hashType,
					}
					err = rsa.VerifyPSS(pub, hashType, params.Digest, params.Signature, pssOpts)
				default:
					// Use PKCS1v15 verification (RS256, RS384, RS512)
					err = rsa.VerifyPKCS1v15(pub, hashType, params.Digest, params.Signature)
				}
			} else {
				// Default to PKCS1v15 verification
				err = rsa.VerifyPKCS1v15(pub, hashType, params.Digest, params.Signature)
			}
			if err == nil {
				valid = true
				break // Verification succeeded with this version
			}
		case *ecdsa.PublicKey:
			// Decode ECDSA signature from ASN.1 DER format
			r, s, err := decodeECDSASignature(params.Signature)
			if err != nil {
				return azkeys.VerifyResponse{}, err
			}
			if ecdsa.Verify(pub, params.Digest, r, s) {
				valid = true
				break // Verification succeeded with this version
			}
		default:
			return azkeys.VerifyResponse{}, &errs.Message{Msg: "unsupported public key type"}
		}
	}

	response := azkeys.VerifyResponse{
		KeyVerifyResult: azkeys.KeyVerifyResult{
			Value: &valid,
		},
	}

	return response, nil
}

// GetPublicKey retrieves the public key in PEM format. When version is
// non-empty, it returns that specific version's public key instead of the
// current one, mirroring how Azure Key Vault serves historical versions.
func (m *MockKeyVaultClient) GetPublicKey(ctx context.Context, name, version string) ([]byte, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	mock, exists := m.keys[name]
	if !exists {
		return nil, &errs.Message{Msg: fmt.Sprintf("key not found: %s", name)}
	}

	publicKey := mock.publicKey
	if version != "" {
		ver, ok := mock.versions[version]
		if !ok {
			return nil, &errs.Message{Msg: fmt.Sprintf("key version not found: %s/%s", name, version)}
		}
		publicKey = ver.publicKey
	}

	// Symmetric keys do not have a public key component
	if publicKey == nil {
		return nil, &errs.Message{Msg: fmt.Sprintf("symmetric keys do not have public keys: %s", name)}
	}

	// Marshal public key to PKIX format
	pubKeyBytes, err := x509.MarshalPKIXPublicKey(publicKey)
	if err != nil {
		return nil, err
	}

	// Encode to PEM
	pemBlock := &pem.Block{
		Type:  "PUBLIC KEY",
		Bytes: pubKeyBytes,
	}

	return pem.EncodeToMemory(pemBlock), nil
}

// Close closes the mock client (no-op for mock).
func (m *MockKeyVaultClient) Close() error {
	return nil
}

// ecdsaSignature represents an ECDSA signature in ASN.1 DER format.
type ecdsaSignature struct {
	R, S *big.Int
}

// encodeECDSASignature encodes r and s values into ASN.1 DER format.
func encodeECDSASignature(r, s *big.Int) ([]byte, error) {
	return asn1.Marshal(ecdsaSignature{R: r, S: s})
}

// decodeECDSASignature decodes ASN.1 DER format signature into r and s values.
func decodeECDSASignature(signature []byte) (*big.Int, *big.Int, error) {
	var sig ecdsaSignature
	_, err := asn1.Unmarshal(signature, &sig)
	if err != nil {
		return nil, nil, err
	}
	return sig.R, sig.S, nil
}

// Decrypt decrypts ciphertext using a key from the mock vault. When
// keyVersion is non-empty, decryption uses that specific version's private
// key instead of the current one, mirroring how Azure Key Vault serves
// historical versions so tests can verify a Decrypter stays pinned across a
// rotation.
func (m *MockKeyVaultClient) Decrypt(ctx context.Context, keyName, keyVersion string, params azkeys.KeyOperationParameters, options *azkeys.DecryptOptions) (azkeys.DecryptResponse, error) {
	if m.decryptErr != nil {
		return azkeys.DecryptResponse{}, m.decryptErr
	}

	m.mu.RLock()
	defer m.mu.RUnlock()

	mock, exists := m.keys[keyName]
	if !exists {
		return azkeys.DecryptResponse{}, &errs.Message{Msg: fmt.Sprintf("key not found: %s", keyName)}
	}

	decryptKey := mock.privateKey
	if keyVersion != "" {
		ver, ok := mock.versions[keyVersion]
		if !ok {
			return azkeys.DecryptResponse{}, &errs.Message{Msg: fmt.Sprintf("key version not found: %s/%s", keyName, keyVersion)}
		}
		decryptKey = ver.privateKey
	}

	// Perform decryption based on key type and algorithm
	var plaintext []byte
	var err error

	switch priv := decryptKey.(type) {
	case *rsa.PrivateKey:
		// Determine decryption algorithm from params
		if params.Algorithm == nil {
			return azkeys.DecryptResponse{}, &errs.Message{Msg: "algorithm must be specified"}
		}

		switch *params.Algorithm {
		case azkeys.EncryptionAlgorithmRSA15:
			// PKCS#1 v1.5 padding
			plaintext, err = rsa.DecryptPKCS1v15(rand.Reader, priv, params.Value) //nolint:staticcheck // SA1019: mocking Azure Key Vault's EncryptionAlgorithmRSA15, which azurekvDecrypter.Decrypt (azurekv.go) exposes for legacy/compatibility mode
		case azkeys.EncryptionAlgorithmRSAOAEP:
			// OAEP with SHA1
			plaintext, err = rsa.DecryptOAEP(crypto.SHA1.New(), rand.Reader, priv, params.Value, nil)
		case azkeys.EncryptionAlgorithmRSAOAEP256:
			// OAEP with SHA256
			plaintext, err = rsa.DecryptOAEP(crypto.SHA256.New(), rand.Reader, priv, params.Value, nil)
		default:
			return azkeys.DecryptResponse{}, &errs.Message{Msg: fmt.Sprintf("unsupported encryption algorithm: %v", *params.Algorithm)}
		}
	default:
		return azkeys.DecryptResponse{}, &errs.Message{Msg: "unsupported private key type for decryption"}
	}

	if err != nil {
		return azkeys.DecryptResponse{}, err
	}

	keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", keyName, mock.version))
	response := azkeys.DecryptResponse{
		KeyOperationResult: azkeys.KeyOperationResult{
			KID:    &keyID,
			Result: plaintext,
		},
	}

	return response, nil
}

// RotateKey rotates a key in the mock vault by creating a new version.
func (m *MockKeyVaultClient) RotateKey(ctx context.Context, name string, options *azkeys.RotateKeyOptions) (azkeys.RotateKeyResponse, error) {
	if m.rotateErr != nil {
		return azkeys.RotateKeyResponse{}, m.rotateErr
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	mock, exists := m.keys[name]
	if !exists {
		return azkeys.RotateKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("key not found: %s", name)}
	}

	// Initialize versions map if not present (for keys created before this fix)
	if mock.versions == nil {
		mock.versions = make(map[string]*keyVersion)
		// Store current version if it exists
		if mock.version != "" && mock.privateKey != nil {
			mock.versions[mock.version] = &keyVersion{
				publicKey:  mock.publicKey,
				privateKey: mock.privateKey,
			}
		}
	}

	// The outgoing version keeps its own tags: Key Vault tags belong to a
	// key version, and a rotation never changes an earlier version's.
	if old, ok := mock.versions[mock.version]; ok {
		old.tags = mock.tags
	} else if mock.version != "" {
		mock.versions[mock.version] = &keyVersion{publicKey: mock.publicKey, privateKey: mock.privateKey, tags: mock.tags}
	}

	// Increment version to simulate rotation
	version := "2" // Simplified - in real implementation, parse and increment
	if mock.version != "" {
		v := 1
		_, _ = fmt.Sscanf(mock.version, "%d", &v) // best-effort parse; v keeps its default of 1 on failure
		version = fmt.Sprintf("%d", v+1)
	}
	mock.version = version

	// Generate a new key pair (simulating rotation)
	var newPrivateKey crypto.PrivateKey
	var newPublicKey crypto.PublicKey
	var err error
	switch mock.keyType {
	case azkeys.KeyTypeRSA, azkeys.KeyTypeRSAHSM:
		keySize := int(2048)
		if mock.keySize != nil {
			keySize = int(*mock.keySize)
		}
		newPrivateKey, err = rsa.GenerateKey(rand.Reader, keySize)
		if err != nil {
			return azkeys.RotateKeyResponse{}, err
		}
		newPublicKey = &newPrivateKey.(*rsa.PrivateKey).PublicKey

	case azkeys.KeyTypeEC, azkeys.KeyTypeECHSM:
		var curve elliptic.Curve
		if mock.curve != nil {
			switch *mock.curve {
			case azkeys.CurveNameP256:
				curve = elliptic.P256()
			case azkeys.CurveNameP384:
				curve = elliptic.P384()
			case azkeys.CurveNameP521:
				curve = elliptic.P521()
			default:
				return azkeys.RotateKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("unsupported curve: %v", *mock.curve)}
			}
		} else {
			curve = elliptic.P256()
		}

		newPrivateKey, err = ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return azkeys.RotateKeyResponse{}, err
		}
		newPublicKey = &newPrivateKey.(*ecdsa.PrivateKey).PublicKey

	case azkeys.KeyTypeOct, azkeys.KeyTypeOctHSM:
		keySize := int32(256)
		if mock.keySize != nil {
			keySize = *mock.keySize
		}
		secretBytes := make([]byte, keySize/8)
		if _, err := rand.Read(secretBytes); err != nil {
			return azkeys.RotateKeyResponse{}, err
		}
		newPrivateKey = secretBytes

	default:
		return azkeys.RotateKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("key rotation not supported for key type: %v", mock.keyType)}
	}

	// Store the new version
	mock.versions[version] = &keyVersion{
		publicKey:  newPublicKey,
		privateKey: newPrivateKey,
	}

	// Update current keys to the new version. Key Vault tags belong to a
	// version: the new one carries none until they are written on it.
	mock.privateKey = newPrivateKey
	mock.publicKey = newPublicKey
	mock.tags = nil

	// Build response
	keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", name, mock.version))
	enabled := true

	response := azkeys.RotateKeyResponse{
		KeyBundle: azkeys.KeyBundle{
			Key: &azkeys.JSONWebKey{
				KID: &keyID,
				Kty: &mock.keyType,
				Crv: mock.curve,
			},
			Attributes: &azkeys.KeyAttributes{
				Enabled: &enabled,
			},
		},
	}

	return response, nil
}

// UpdateKey replaces the tags of one key version when the parameters carry
// them: version, or the current version when version is empty. Key Vault
// tags belong to a version, so the other versions' tags are unchanged.
func (m *MockKeyVaultClient) UpdateKey(ctx context.Context, name string, version string, parameters azkeys.UpdateKeyParameters, options *azkeys.UpdateKeyOptions) (azkeys.UpdateKeyResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.updateErr != nil {
		return azkeys.UpdateKeyResponse{}, m.updateErr
	}
	mock, exists := m.keys[name]
	if !exists {
		return azkeys.UpdateKeyResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "KeyNotFound"}
	}
	if version == "" || version == mock.version {
		if parameters.Tags != nil {
			mock.tags = parameters.Tags
		}
		keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", name, mock.version))
		return azkeys.UpdateKeyResponse{KeyBundle: azkeys.KeyBundle{Key: &azkeys.JSONWebKey{KID: &keyID}, Tags: mock.tags}}, nil
	}
	ver, ok := mock.versions[version]
	if !ok {
		return azkeys.UpdateKeyResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "KeyNotFound"}
	}
	if parameters.Tags != nil {
		ver.tags = parameters.Tags
	}
	keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", name, version))
	return azkeys.UpdateKeyResponse{KeyBundle: azkeys.KeyBundle{Key: &azkeys.JSONWebKey{KID: &keyID}, Tags: ver.tags}}, nil
}

// ImportKey imports a key into the mock vault.
func (m *MockKeyVaultClient) ImportKey(ctx context.Context, name string, params azkeys.ImportKeyParameters, options *azkeys.ImportKeyOptions) (azkeys.ImportKeyResponse, error) {
	if m.createErr != nil {
		return azkeys.ImportKeyResponse{}, m.createErr
	}
	if err := mockObjectName(name); err != nil {
		return azkeys.ImportKeyResponse{}, err
	}

	m.mu.Lock()
	defer m.mu.Unlock()

	m.lastImportName = name
	m.lastImportParams = params

	// Check if key already exists
	if _, exists := m.keys[name]; exists {
		return azkeys.ImportKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("key already exists: %s", name)}
	}

	// Import the key from JWK format
	jwk := params.Key
	if jwk == nil {
		return azkeys.ImportKeyResponse{}, &errs.Message{Msg: "key cannot be nil"}
	}

	mock := &mockKey{
		name:     name,
		keyType:  *jwk.Kty,
		enabled:  true,
		version:  "1",
		tags:     params.Tags,
		versions: make(map[string]*keyVersion),
	}

	// For import, we don't actually reconstruct the private key from JWK
	// We just store placeholder keys for the mock (since we can't verify actual import in tests)
	var err error
	switch *jwk.Kty {
	case azkeys.KeyTypeRSA, azkeys.KeyTypeRSAHSM:
		// Generate a placeholder RSA key
		keySize := int32(2048)
		mock.keySize = &keySize
		mock.privateKey, err = rsa.GenerateKey(rand.Reader, int(keySize))
		if err != nil {
			return azkeys.ImportKeyResponse{}, err
		}
		mock.publicKey = &mock.privateKey.(*rsa.PrivateKey).PublicKey
		// Store the initial version
		mock.versions["1"] = &keyVersion{
			publicKey:  mock.publicKey,
			privateKey: mock.privateKey,
		}

	case azkeys.KeyTypeEC, azkeys.KeyTypeECHSM:
		// Generate a placeholder ECDSA key
		var curve elliptic.Curve
		if jwk.Crv != nil {
			mock.curve = jwk.Crv
			switch *jwk.Crv {
			case azkeys.CurveNameP256:
				curve = elliptic.P256()
			case azkeys.CurveNameP384:
				curve = elliptic.P384()
			case azkeys.CurveNameP521:
				curve = elliptic.P521()
			default:
				return azkeys.ImportKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("unsupported curve: %v", *jwk.Crv)}
			}
		} else {
			curve = elliptic.P256()
			p256 := azkeys.CurveNameP256
			mock.curve = &p256
		}

		mock.privateKey, err = ecdsa.GenerateKey(curve, rand.Reader)
		if err != nil {
			return azkeys.ImportKeyResponse{}, err
		}
		mock.publicKey = &mock.privateKey.(*ecdsa.PrivateKey).PublicKey
		// Store the initial version
		mock.versions["1"] = &keyVersion{
			publicKey:  mock.publicKey,
			privateKey: mock.privateKey,
		}

	default:
		return azkeys.ImportKeyResponse{}, &errs.Message{Msg: fmt.Sprintf("unsupported key type for import: %v", *jwk.Kty)}
	}

	m.keys[name] = mock

	// Build response
	keyID := azkeys.ID(fmt.Sprintf("https://mock-vault.vault.azure.net/keys/%s/%s", name, mock.version))
	enabled := true

	response := azkeys.ImportKeyResponse{
		KeyBundle: azkeys.KeyBundle{
			Key: &azkeys.JSONWebKey{
				KID: &keyID,
				Kty: jwk.Kty,
				Crv: mock.curve,
			},
			Attributes: &azkeys.KeyAttributes{
				Enabled: &enabled,
			},
			// The fake keeps the key's tags across versions.
			Tags: mock.tags,
		},
	}

	return response, nil
}

// MockSecretsClient is a mock implementation of the SecretsClient interface
// for testing. It mirrors MockKeyVaultClient's shape (in-memory storage,
// SetXError error injection) so GenerateSymmetricKey/GetSymmetricKey --
// which call SecretsClient rather than KeyVaultClient -- can be exercised
// the same way CreateKey/GetKey already are, without a live Azure Key
// Vault. It lives here rather than in a _test.go file so it can be shared
// across package boundaries (e.g. pkg/seal's cloud-seal-strategy tests)
// exactly as MockKeyVaultClient already is.
type MockSecretsClient struct {
	secrets  map[string]*string            // name -> stored value; a present key with a nil value simulates a secret Azure reports with no Value
	tags     map[string]map[string]*string // name -> tags the secret was set with
	// current is the version identifier of each secret's current version
	// (the one secrets and tags hold); older holds the versions a later
	// SetSecret superseded. Key Vault tags belong to a secret version, so
	// GetSecret names the version it read and UpdateSecretProperties tags
	// only the version it is given (go-xkms#3292 review round 9).
	current  map[string]string
	older    map[string]map[string]*mockSecretVersion
	versions int
	// tagUpdates records each UpdateSecretProperties call as name/version.
	tagUpdates []string
	setCalls   int
	setErr     error
	getErr     error
	mu         sync.RWMutex
}

// mockSecretVersion is a superseded version of a mock secret.
type mockSecretVersion struct {
	value *string
	tags  map[string]*string
}

// newVersionLocked supersedes name's current version, if any, and returns
// the identifier of the version that replaces it. m.mu must be held.
func (m *MockSecretsClient) newVersionLocked(name string) string {
	if m.current == nil {
		m.current = make(map[string]string)
	}
	if m.older == nil {
		m.older = make(map[string]map[string]*mockSecretVersion)
	}
	if prev, ok := m.current[name]; ok {
		if _, exists := m.secrets[name]; exists {
			if m.older[name] == nil {
				m.older[name] = make(map[string]*mockSecretVersion)
			}
			m.older[name][prev] = &mockSecretVersion{value: m.secrets[name], tags: m.tags[name]}
		}
	}
	m.versions++
	version := fmt.Sprintf("%032x", m.versions)
	m.current[name] = version
	return version
}

// mockSecretID is the identifier Key Vault gives a secret version.
func mockSecretID(name, version string) *azsecrets.ID {
	id := azsecrets.ID("https://mock-vault.vault.azure.net/secrets/" + name + "/" + version)
	return &id
}

// CurrentSecretVersion returns the identifier of name's current version.
func (m *MockSecretsClient) CurrentSecretVersion(name string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.current[name]
}

// SecretVersionTags returns the tags of one version of name: the current
// one or a superseded one.
func (m *MockSecretsClient) SecretVersionTags(name, version string) map[string]*string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if version == m.current[name] {
		return m.tags[name]
	}
	if v := m.older[name][version]; v != nil {
		return v.tags
	}
	return nil
}

// SecretTagUpdates returns the name/version of each UpdateSecretProperties
// call, in order.
func (m *MockSecretsClient) SecretTagUpdates() []string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return append([]string(nil), m.tagUpdates...)
}

// NewMockSecretsClient creates a new mock Azure Key Vault secrets client for testing.
func NewMockSecretsClient() *MockSecretsClient {
	return &MockSecretsClient{
		secrets: make(map[string]*string),
	}
}

// SetSetError sets an error to be returned by SetSecret operations.
func (m *MockSecretsClient) SetSetError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.setErr = err
}

// SetGetError sets an error to be returned by GetSecret operations.
func (m *MockSecretsClient) SetGetError(err error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.getErr = err
}

// SetSecretValue directly stores value under name, bypassing SetSecret. This
// lets tests simulate secret data GenerateSymmetricKey itself would never
// produce -- a nil value, or content that is not valid base64 -- so
// GetSymmetricKey's handling of malformed Key Vault data can be exercised.
func (m *MockSecretsClient) SetSecretValue(name string, value *string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.newVersionLocked(name)
	m.secrets[name] = value
}

// DeleteSecretValue removes name, simulating a secret deleted directly in
// Key Vault out of band from this backend's in-memory metadata (which
// still records the key from an earlier GenerateSymmetricKey call).
func (m *MockSecretsClient) DeleteSecretValue(name string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	delete(m.secrets, name)
	delete(m.current, name)
	delete(m.older, name)
}

// SetSecretCallCount returns the number of times SetSecret has succeeded
// (i.e. was called while no setErr was configured), letting tests assert a
// symmetric key is generated exactly once even when a caller such as
// seal.EnsureSealKey provisions idempotently across multiple calls.
func (m *MockSecretsClient) SetSecretCallCount() int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.setCalls
}

// SetSecret stores a secret in the mock vault.
func (m *MockSecretsClient) SetSecret(ctx context.Context, name string, params azsecrets.SetSecretParameters, options *azsecrets.SetSecretOptions) (azsecrets.SetSecretResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()

	if m.setErr != nil {
		return azsecrets.SetSecretResponse{}, m.setErr
	}
	if err := mockObjectName(name); err != nil {
		return azsecrets.SetSecretResponse{}, err
	}

	version := m.newVersionLocked(name)
	m.secrets[name] = params.Value
	if m.tags == nil {
		m.tags = make(map[string]map[string]*string)
	}
	m.tags[name] = params.Tags
	m.setCalls++

	return azsecrets.SetSecretResponse{
		Secret: azsecrets.Secret{ID: mockSecretID(name, version), Value: params.Value, Tags: params.Tags},
	}, nil
}

// GetSecret retrieves a secret from the mock vault. A name with no stored
// entry returns a "not found" error, mirroring how MockKeyVaultClient.GetKey
// reports a missing key.
func (m *MockSecretsClient) GetSecret(ctx context.Context, name, version string, options *azsecrets.GetSecretOptions) (azsecrets.GetSecretResponse, error) {
	m.mu.RLock()
	defer m.mu.RUnlock()

	if m.getErr != nil {
		return azsecrets.GetSecretResponse{}, m.getErr
	}
	if err := mockObjectName(name); err != nil {
		return azsecrets.GetSecretResponse{}, err
	}

	value, exists := m.secrets[name]
	if !exists {
		// Key Vault answers a lookup of a missing secret with a 404.
		return azsecrets.GetSecretResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "SecretNotFound"}
	}
	current := m.current[name]
	if version != "" && version != current {
		old := m.older[name][version]
		if old == nil {
			return azsecrets.GetSecretResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "SecretVersionNotFound"}
		}
		return azsecrets.GetSecretResponse{
			Secret: azsecrets.Secret{ID: mockSecretID(name, version), Value: old.value, Tags: old.tags},
		}, nil
	}

	return azsecrets.GetSecretResponse{
		Secret: azsecrets.Secret{ID: mockSecretID(name, current), Value: value, Tags: m.tags[name]},
	}, nil
}

// SetSecretTags sets the tags of a stored secret, as a secret another writer
// created would carry.
func (m *MockSecretsClient) SetSecretTags(name string, tags map[string]*string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.tags == nil {
		m.tags = make(map[string]map[string]*string)
	}
	m.tags[name] = tags
}

// UpdateSecretProperties replaces the tags of a stored secret and leaves its
// value as it is; a missing secret is a 404, as Key Vault answers.
func (m *MockSecretsClient) UpdateSecretProperties(ctx context.Context, name, version string, params azsecrets.UpdateSecretPropertiesParameters, options *azsecrets.UpdateSecretPropertiesOptions) (azsecrets.UpdateSecretPropertiesResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.secrets[name]; !exists {
		return azsecrets.UpdateSecretPropertiesResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "SecretNotFound"}
	}
	m.tagUpdates = append(m.tagUpdates, name+"/"+version)
	current := m.current[name]
	if version != "" && version != current {
		// Key Vault tags the version it is given, not the current one.
		old := m.older[name][version]
		if old == nil {
			return azsecrets.UpdateSecretPropertiesResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "SecretVersionNotFound"}
		}
		old.tags = params.Tags
		return azsecrets.UpdateSecretPropertiesResponse{Secret: azsecrets.Secret{ID: mockSecretID(name, version), Value: old.value, Tags: params.Tags}}, nil
	}
	if m.tags == nil {
		m.tags = make(map[string]map[string]*string)
	}
	m.tags[name] = params.Tags
	return azsecrets.UpdateSecretPropertiesResponse{Secret: azsecrets.Secret{ID: mockSecretID(name, current), Value: m.secrets[name], Tags: params.Tags}}, nil
}

// DeleteSecret deletes a secret; a missing one is a 404, as Key Vault answers.
func (m *MockSecretsClient) DeleteSecret(ctx context.Context, name string, options *azsecrets.DeleteSecretOptions) (azsecrets.DeleteSecretResponse, error) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if _, exists := m.secrets[name]; !exists {
		return azsecrets.DeleteSecretResponse{}, &azcore.ResponseError{StatusCode: http.StatusNotFound, ErrorCode: "SecretNotFound"}
	}
	delete(m.secrets, name)
	delete(m.tags, name)
	delete(m.current, name)
	delete(m.older, name)
	return azsecrets.DeleteSecretResponse{}, nil
}
