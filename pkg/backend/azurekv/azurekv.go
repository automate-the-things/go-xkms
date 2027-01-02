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
	"crypto/rsa"
	"crypto/x509"
	"encoding/asn1"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"slices"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/internal/leaselock"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azcore/policy"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/importtoken"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"golang.org/x/crypto/cryptobyte"
	cryptobyte_asn1 "golang.org/x/crypto/cryptobyte/asn1"
)

// KeyVaultClient defines the interface for Azure Key Vault operations.
// This interface allows for mocking in tests. It lists exactly the
// operations Backend calls; WrapKey, UnwrapKey and NewListKeyPropertiesPager
// were removed (go-xkms#705) because no Backend method ever called them --
// Backend.WrapKey wraps key material client-side against the BYOK
// key-encryption key's public half (see azurekv_importexport.go), and
// Backend.UnwrapKey is unsupported because Azure Key Vault's HSM performs
// the corresponding unwrap itself during ImportKey (go-xkms#1342) rather
// than through Azure Key Vault's own wrap/unwrap key operations, and
// ListKeys is reconstructed from local metadata rather than Key Vault's
// paginated key listing. An unused interface method can only be covered by
// a test that calls it directly with no Backend behavior to assert, which
// is coverage padding, not a real test.
type KeyVaultClient interface {
	CreateKey(ctx context.Context, name string, params azkeys.CreateKeyParameters, options *azkeys.CreateKeyOptions) (azkeys.CreateKeyResponse, error)
	GetKey(ctx context.Context, name, version string, options *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error)
	DeleteKey(ctx context.Context, name string, options *azkeys.DeleteKeyOptions) (azkeys.DeleteKeyResponse, error)
	Sign(ctx context.Context, keyName, keyVersion string, params azkeys.SignParameters, options *azkeys.SignOptions) (azkeys.SignResponse, error)
	Verify(ctx context.Context, keyName, keyVersion string, params azkeys.VerifyParameters, options *azkeys.VerifyOptions) (azkeys.VerifyResponse, error)
	Decrypt(ctx context.Context, keyName, keyVersion string, params azkeys.KeyOperationParameters, options *azkeys.DecryptOptions) (azkeys.DecryptResponse, error)
	ImportKey(ctx context.Context, name string, params azkeys.ImportKeyParameters, options *azkeys.ImportKeyOptions) (azkeys.ImportKeyResponse, error)
	GetPublicKey(ctx context.Context, name, version string) ([]byte, error)
	RotateKey(ctx context.Context, name string, options *azkeys.RotateKeyOptions) (azkeys.RotateKeyResponse, error)
	Close() error
}

// realKeyVaultClient wraps the actual Azure Key Vault client to implement our interface.
type realKeyVaultClient struct {
	*azkeys.Client
}

func (r *realKeyVaultClient) CreateKey(ctx context.Context, name string, params azkeys.CreateKeyParameters, options *azkeys.CreateKeyOptions) (azkeys.CreateKeyResponse, error) {
	return r.Client.CreateKey(ctx, name, params, options)
}

func (r *realKeyVaultClient) GetKey(ctx context.Context, name, version string, options *azkeys.GetKeyOptions) (azkeys.GetKeyResponse, error) {
	return r.Client.GetKey(ctx, name, version, options)
}

func (r *realKeyVaultClient) DeleteKey(ctx context.Context, name string, options *azkeys.DeleteKeyOptions) (azkeys.DeleteKeyResponse, error) {
	return r.Client.DeleteKey(ctx, name, options)
}

func (r *realKeyVaultClient) Sign(ctx context.Context, keyName, keyVersion string, params azkeys.SignParameters, options *azkeys.SignOptions) (azkeys.SignResponse, error) {
	return r.Client.Sign(ctx, keyName, keyVersion, params, options)
}

func (r *realKeyVaultClient) Verify(ctx context.Context, keyName, keyVersion string, params azkeys.VerifyParameters, options *azkeys.VerifyOptions) (azkeys.VerifyResponse, error) {
	return r.Client.Verify(ctx, keyName, keyVersion, params, options)
}

func (r *realKeyVaultClient) Decrypt(ctx context.Context, keyName, keyVersion string, params azkeys.KeyOperationParameters, options *azkeys.DecryptOptions) (azkeys.DecryptResponse, error) {
	return r.Client.Decrypt(ctx, keyName, keyVersion, params, options)
}

func (r *realKeyVaultClient) ImportKey(ctx context.Context, name string, params azkeys.ImportKeyParameters, options *azkeys.ImportKeyOptions) (azkeys.ImportKeyResponse, error) {
	return r.Client.ImportKey(ctx, name, params, options)
}

func (r *realKeyVaultClient) GetPublicKey(ctx context.Context, name, version string) ([]byte, error) {
	// Get the key first
	resp, err := r.Client.GetKey(ctx, name, version, nil)
	if err != nil {
		return nil, err
	}

	// Extract and encode public key
	if resp.Key == nil {
		return nil, &errs.Message{Msg: "no key in response"}
	}

	// Convert JWK to crypto.PublicKey
	pubKey, err := jwkToPublicKey(resp.Key)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to convert JWK to public key", Err: err}
	}

	// Marshal to PKIX format
	derBytes, err := x509.MarshalPKIXPublicKey(pubKey)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to marshal public key", Err: err}
	}

	return derBytes, nil
}

func (r *realKeyVaultClient) RotateKey(ctx context.Context, name string, options *azkeys.RotateKeyOptions) (azkeys.RotateKeyResponse, error) {
	return r.Client.RotateKey(ctx, name, options)
}

func (r *realKeyVaultClient) Close() error {
	// Azure SDK client doesn't require explicit closing
	return nil
}

// Backend implements the types.KeyProvider interface for Azure Key Vault.
// It provides secure key management operations using Azure Key Vault. Key
// metadata (the CN -> Azure Key Vault key/secret descriptor) is persisted
// through Config.KeyStorage, never cached in process memory: a process that
// lost that record on restart would report a key that genuinely exists in
// the vault as not found, and pkg/seal.EnsureSealKey would generate a NEW
// seal key rather than reusing the one already wrapping existing data
// (go-xkms#1098, mirroring the awskms fix from go-xkms#839).
// storage.Backend implementations are required to be thread-safe (see
// pkg/storage.Backend), so no additional locking wraps metadata reads/writes
// here.
type Backend struct {
	config        *Config
	client        KeyVaultClient
	secretsClient SecretsClient // lazily initialized by initSecretsClient; see azurekv_symmetric.go
	// importTokens binds each in-flight GetImportParameters -> WrapKey ->
	// ImportKey ceremony's opaque token (ImportParameters.ImportToken) to
	// the BYOK key-encryption key's kid and the wrapping algorithm it was
	// issued for (go-xkms#1342). Unlike the local-unwrap ceremony this
	// backend used before go-xkms#1342, no key material of any kind is
	// stored here: Azure Key Vault's own HSM holds the KEK's private half
	// and performs the unwrap, so kekBinding is pure bookkeeping and needs
	// no destroy callback. It remains a bounded, TTL-enforced, single-use
	// store rather than a plain map (go-xkms#1261): a caller that requests
	// import parameters and never completes the ceremony must not be able
	// to grow this state without limit.
	importTokens *importtoken.Store[*kekBinding]
	tracker      types.AEADSafetyTracker
	mu           sync.RWMutex // guards client/secretsClient initialization

	// locks holds a key's rotation lock; nil is rotationLocks. Only a test
	// sets it, to stand for another process.
	locks *leaselock.Locker

	// transport carries the requests of both clients; nil is the SDK's own.
	// Only a test sets it.
	transport policy.Transporter
}

// rotationLocks is the rotation lock every Backend of the process shares.
var rotationLocks = leaselock.New(nil, "azurekv/rotation/", 0)

// NewBackend creates a new Azure Key Vault backend instance.
// It initializes the Azure Key Vault client with the provided configuration.
func NewBackend(config *Config) (*Backend, error) {
	if err := config.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "config validation failed", Err: err}
	}

	// Create default tracker if none provided
	tracker := config.Tracker
	if tracker == nil {
		tracker = backend.NewMemoryAEADTracker()
	}

	b := &Backend{
		config:       config,
		importTokens: importtoken.New[*kekBinding](0, 0, nil),
		tracker:      tracker,
	}

	return b, nil
}

// NewBackendWithClient creates a new Azure Key Vault backend with a custom client.
// This is primarily used for testing with mock clients.
func NewBackendWithClient(config *Config, client KeyVaultClient) (*Backend, error) {
	if err := config.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "config validation failed", Err: err}
	}

	// Create default tracker if none provided
	tracker := config.Tracker
	if tracker == nil {
		tracker = backend.NewMemoryAEADTracker()
	}

	b := &Backend{
		config:       config,
		client:       client,
		importTokens: importtoken.New[*kekBinding](0, 0, nil),
		tracker:      tracker,
	}

	return b, nil
}

// NewBackendWithClients creates a new Azure Key Vault backend with both a
// custom key-vault client and a custom secrets client injected. Symmetric
// key operations (GenerateSymmetricKey/GetSymmetricKey in
// azurekv_symmetric.go) go through the secrets client rather than client,
// because standard-tier Key Vault has no oct (symmetric) key type through
// the Keys API; every other operation goes through client, exactly as with
// NewBackendWithClient. This is primarily used for testing with mock/fake
// clients.
func NewBackendWithClients(config *Config, client KeyVaultClient, secretsClient SecretsClient) (*Backend, error) {
	b, err := NewBackendWithClient(config, client)
	if err != nil {
		return nil, err
	}
	b.secretsClient = secretsClient
	return b, nil
}

// hasServicePrincipal reports whether the backend is configured with a full
// Azure service principal (tenant, client ID, and client secret), the
// prerequisite for azidentity.NewClientSecretCredential over
// azidentity.NewDefaultAzureCredential.
func (b *Backend) hasServicePrincipal() bool {
	return b.config.ClientID != "" && b.config.TenantID != "" && b.config.ClientSecret != nil
}

// newClientSecretCredential builds an azidentity.ClientSecretCredential from
// the configured service principal. azidentity.NewClientSecretCredential
// takes the client secret as a plain string — the documented third-party-SDK
// boundary (go-xkms#610): the plaintext leaves ClientSecret's SecretValue
// enclave only for the duration of this constructor call.
func (b *Backend) newClientSecretCredential(ctx context.Context, credOptions *azidentity.ClientSecretCredentialOptions) (*azidentity.ClientSecretCredential, error) {
	clientSecret, err := types.SecretValueBytes(ctx, b.config.ClientSecret)
	if err != nil {
		return nil, err
	}
	return azidentity.NewClientSecretCredential(
		b.config.TenantID,
		b.config.ClientID,
		string(clientSecret),
		credOptions,
	)
}

// initClient initializes the Azure Key Vault client if not already initialized.
// Uses double-checked locking pattern to minimize contention.
func (b *Backend) initClient(ctx context.Context) error {
	// Fast path: check if client is already initialized with read lock
	b.mu.RLock()
	if b.client != nil {
		b.mu.RUnlock()
		return nil
	}
	b.mu.RUnlock()

	// Slow path: acquire write lock and double-check
	b.mu.Lock()
	defer b.mu.Unlock()

	// Double-check after acquiring write lock
	if b.client != nil {
		return nil
	}

	var client *azkeys.Client
	clientOptions := &azkeys.ClientOptions{ClientOptions: azcore.ClientOptions{Transport: b.transport}}
	switch {
	case b.config.Credentials != nil:
		// The credential source, when set, is the only credential used
		var err error
		client, err = azkeys.NewClient(b.config.VaultURL, &tokenCredential{source: b.config.Credentials}, clientOptions)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to create Azure Key Vault client", Err: err}
		}
	case b.hasServicePrincipal():
		// Use ClientSecretCredential for service principal authentication
		// with additional allowed tenants
		credOptions := &azidentity.ClientSecretCredentialOptions{
			AdditionallyAllowedTenants: []string{"*"},
		}
		cred, err := b.newClientSecretCredential(ctx, credOptions)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to create client secret credential", Err: err}
		}

		// Create Azure Key Vault client with ClientSecretCredential
		client, err = azkeys.NewClient(b.config.VaultURL, cred, clientOptions)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to create Azure Key Vault client", Err: err}
		}
	default:
		// Use DefaultAzureCredential for managed identity or other auth methods
		credOptions := &azidentity.DefaultAzureCredentialOptions{
			AdditionallyAllowedTenants: []string{"*"},
		}
		cred, err := azidentity.NewDefaultAzureCredential(credOptions)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to create Azure credential", Err: err}
		}

		// Create Azure Key Vault client
		client, err = azkeys.NewClient(b.config.VaultURL, cred, clientOptions)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to create Azure Key Vault client", Err: err}
		}
	}

	b.client = &realKeyVaultClient{Client: client}

	return nil
}

// Capabilities returns the capabilities of this backend.
// Azure Key Vault is a cloud-based HSM service with hardware-backed security.
// Symmetric encryption is supported by storing AES keys as secrets (not oct key type).
// SecurityLevel is Medium - keys are protected by cloud HSMs but network-dependent.
func (b *Backend) Capabilities() types.Capabilities {
	caps := types.NewHardwareCapabilities()
	caps.SymmetricEncryption = true // Supported via Secrets API
	caps.Import = true              // Supported via ImportKey API
	caps.Export = false             // Azure KV does not allow key extraction for security
	caps.SecurityLevel = types.SecurityLevelMedium
	// getKeyParameters creates the RSA sizes in rsaKeySizes and the curves
	// in eccCurves; symmetric keys are AES secrets of any GCM size.
	caps.KeyAlgorithms = types.KeyAlgorithms{
		RSAKeySizes: slices.Sorted(maps.Keys(rsaKeySizes)),
		ECDSACurves: slices.Sorted(maps.Keys(eccCurves)),
		Symmetric:   []types.SymmetricAlgorithm{types.SymmetricAES128GCM, types.SymmetricAES192GCM, types.SymmetricAES256GCM},
	}
	return caps
}

// Get retrieves data for a key with the specified attributes and extension.
// For Azure Key Vault, this retrieves the public key or metadata associated with the key.
// The public key of a TLS key is that of the version its record names, the one it signs with.
func (b *Backend) Get(attrs *types.KeyAttributes, extension types.FSExtension) ([]byte, error) {
	if attrs == nil {
		return nil, &errs.Message{Msg: "attributes cannot be nil"}
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	// For metadata/blob extensions, return stored metadata
	if extension == backend.FSEXT_PRIVATE_BLOB || extension == backend.FSEXT_PUBLIC_BLOB {
		data, err := storage.GetKey(ctx, b.config.KeyStorage, attrs.CN)
		if err != nil {
			return nil, &errs.Detail{Err: backend.ErrFileNotFound, Detail: attrs.CN}
		}
		return data, nil
	}

	// For public key extensions, retrieve from Azure Key Vault
	if extension == backend.FSEXT_PUBLIC_PKCS1 || extension == backend.FSEXT_PUBLIC_PEM {
		version, err := b.recordedVersion(ctx, attrs)
		if err != nil {
			return nil, err
		}
		pubKey, err := b.client.GetPublicKey(ctx, attrs.CN, version)
		if err != nil {
			return nil, &errs.Detail{Err: backend.ErrFileNotFound, Detail: fmt.Sprintf("failed to get public key: %v", err)}
		}
		return pubKey, nil
	}

	return nil, &errs.Detail{Err: backend.ErrInvalidExtension, Detail: "extension not supported for Azure Key Vault"}
}

// Save stores data for a key with the specified attributes and extension.
// For Azure Key Vault, this creates a new key or stores metadata.
func (b *Backend) Save(attrs *types.KeyAttributes, data []byte, extension types.FSExtension, overwrite bool) error {
	if attrs == nil {
		return &errs.Message{Msg: "attributes cannot be nil"}
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return err
	}

	// Check if metadata already exists
	if !overwrite {
		exists, err := storage.KeyExists(ctx, b.config.KeyStorage, attrs.CN)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to check key existence", Err: err}
		}
		if exists {
			return &errs.Detail{Err: ErrKeyAlreadyExists, Detail: attrs.CN}
		}
	}

	// Store metadata
	if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, data); err != nil {
		return &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}

	return nil
}

// Delete removes all data associated with a key identified by its attributes.
// For Azure Key Vault, this deletes the key, then removes its metadata. A key
// Key Vault no longer has (a 404) counts as deleted, so Delete is
// idempotent. Any other Key Vault failure is returned and the metadata kept:
// the key stays discoverable through ListKeys until it is really gone.
func (b *Backend) Delete(attrs *types.KeyAttributes) error {
	if attrs == nil {
		return &errs.Message{Msg: "attributes cannot be nil"}
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return err
	}

	if _, err := b.client.DeleteKey(ctx, attrs.CN, nil); err != nil {
		var respErr *azcore.ResponseError
		if !errors.As(err, &respErr) || respErr.StatusCode != http.StatusNotFound {
			return &errs.Wrapped{Msg: "failed to delete key", Err: err}
		}
	}

	// The key is gone: remove its metadata. A missing entry is not an
	// error here (Delete is idempotent).
	if err := storage.DeleteKey(ctx, b.config.KeyStorage, attrs.CN); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return &errs.Wrapped{Msg: "failed to remove key metadata", Err: err}
	}

	return nil
}

// Close releases any resources held by the backend. Config.KeyStorage's
// lifecycle belongs to the caller that constructed it (it may be shared, or
// outlive this backend across a restart), so Close never touches it -- only
// the Azure client handles and the transient importTokens store are released
// here.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	b.importTokens.Close()
	if b.client != nil {
		if err := b.client.Close(); err != nil {
			return err
		}
		b.client = nil
	}
	// SecretsClient has no Close method -- *azsecrets.Client requires none --
	// so only the reference is dropped, which is what makes initSecretsClient
	// re-create a real client if this Backend is reused after Close.
	b.secretsClient = nil

	return nil
}

// CreateKey creates a new Azure Key Vault key with the specified attributes.
// Returns the key ID of the created key.
// This operation is idempotent - if the key already exists, it returns the existing key ID.
func (b *Backend) CreateKey(attrs *types.KeyAttributes) (string, error) {
	if attrs == nil {
		return "", &errs.Message{Msg: "attributes cannot be nil"}
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return "", err
	}

	// Check if key already exists (idempotent operation)
	b.mu.RLock()
	existingResp, err := b.client.GetKey(ctx, attrs.CN, "", nil)
	b.mu.RUnlock()

	if err == nil && existingResp.Key != nil && existingResp.Key.KID != nil {
		// Key already exists, return its ID
		return string(*existingResp.Key.KID), nil
	}

	// Create key parameters based on algorithm
	params, err := b.getKeyParameters(attrs)
	if err != nil {
		return "", err
	}

	// Create the key
	resp, err := b.client.CreateKey(ctx, attrs.CN, params, nil)
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to create Azure Key Vault key", Err: err}
	}

	if resp.Key == nil || resp.Key.KID == nil {
		return "", &errs.Message{Msg: "invalid response from Azure Key Vault"}
	}

	keyID := *resp.Key.KID

	// Store metadata. key_type is serialized through its String() form (not
	// the raw uint8 value, and not a bare string() conversion of it) because
	// ListKeys reads it back with types.ParseKeyType, which expects the
	// same "SIGNING"-style spelling; a raw numeric value round-trips through
	// json.Marshal as a JSON number and silently fails ListKeys' .(string)
	// type assertion, dropping the key's type on every read (go-xkms#705).
	metadata := map[string]interface{}{
		"key_id":    keyID,
		"key_type":  attrs.KeyType.String(),
		"cn":        attrs.CN,
		"algorithm": attrs.KeyAlgorithm.String(),
	}

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return string(keyID), &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, metadataBytes); err != nil {
		return string(keyID), &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}

	return string(keyID), nil
}

// Sign signs a digest using the Azure Key Vault key.
// Note: This method uses default PKCS#1 v1.5 padding. For PSS signatures, use Signer() instead.
func (b *Backend) Sign(attrs *types.KeyAttributes, digest []byte) ([]byte, error) {
	if attrs == nil {
		return nil, &errs.Message{Msg: "attributes cannot be nil"}
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	// Get signing algorithm (use attrs.Hash as default, no PSS)
	var opts crypto.SignerOpts = attrs.Hash
	if opts.HashFunc() == 0 { // opts holds a crypto.Hash value, so it can never itself be nil (SA4023)
		opts = crypto.SHA256
	}
	algorithm, err := b.getSigningAlgorithm(attrs, opts)
	if err != nil {
		return nil, err
	}

	// Build sign parameters
	params := azkeys.SignParameters{
		Algorithm: &algorithm,
		Value:     digest,
	}

	// Perform signing
	version, err := b.recordedVersion(ctx, attrs)
	if err != nil {
		return nil, err
	}
	resp, err := b.client.Sign(ctx, attrs.CN, version, params, nil)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "Azure Key Vault sign operation failed", Err: err}
	}

	if attrs.KeyAlgorithm == x509.ECDSA {
		return ecdsaResultToDER(resp.Result, algorithm)
	}
	return resp.Result, nil
}

// ecdsaFieldSizes is the size in bytes of r and of s in a signature under
// each algorithm: the field size of the one curve Key Vault pairs with it.
var ecdsaFieldSizes = map[azkeys.SignatureAlgorithm]int{
	azkeys.SignatureAlgorithmES256: 32, // P-256
	azkeys.SignatureAlgorithmES384: 48, // P-384
	azkeys.SignatureAlgorithmES512: 66, // P-521
}

// ecdsaResultToDER normalizes an Azure Key Vault ECDSA signature under
// algorithm to ASN.1 DER, which the crypto.Signer contract (and therefore
// x509, SSH, and every other consumer) requires. Key Vault documents one form
// for the reply, the fixed-width r‖s of RFC 7518 section 3.4, so the length
// decides and not the first bytes: a reply of exactly twice the curve's field
// size (64, 96 or 132 bytes) is r‖s, even when it begins with bytes that
// decode as DER. A DER reply of exactly that length is therefore read as r‖s
// too; the service sends none, and in DER it takes an r and s that are
// together some six bytes short. A reply of any other length must be one
// complete DER SEQUENCE of r and s with nothing after it, which is returned
// unchanged, or it is refused.
func ecdsaResultToDER(sig []byte, algorithm azkeys.SignatureAlgorithm) ([]byte, error) {
	half, ok := ecdsaFieldSizes[algorithm]
	if !ok {
		return nil, &errs.Detail{Err: ErrInvalidAlgorithm, Detail: fmt.Sprintf("%s is not an ECDSA algorithm", algorithm)}
	}
	if len(sig) != 2*half {
		var inner cryptobyte.String
		input := cryptobyte.String(sig)
		if !input.ReadASN1(&inner, cryptobyte_asn1.SEQUENCE) || !input.Empty() ||
			!inner.ReadASN1Integer(new(big.Int)) || !inner.ReadASN1Integer(new(big.Int)) || !inner.Empty() {
			return nil, &errs.Message{Msg: fmt.Sprintf("azurekv: a %d-byte reply is neither the %d-byte r and s of %s nor their DER form", len(sig), 2*half, algorithm)}
		}
		return sig, nil
	}
	r := new(big.Int).SetBytes(sig[:half])
	s := new(big.Int).SetBytes(sig[half:])
	der, err := asn1.Marshal(struct{ R, S *big.Int }{r, s})
	if err != nil {
		return nil, &errs.Wrapped{Msg: "azurekv: encode ECDSA signature", Err: err}
	}
	return der, nil
}

// Verify verifies a signature using the Azure Key Vault key.
// Note: This method uses default PKCS#1 v1.5 padding. For PSS verification, use local verification after Signer() instead.
func (b *Backend) Verify(attrs *types.KeyAttributes, digest, signature []byte) error {
	if attrs == nil {
		return &errs.Message{Msg: "attributes cannot be nil"}
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return err
	}

	// Get signing algorithm (use attrs.Hash as default, no PSS)
	var opts crypto.SignerOpts = attrs.Hash
	if opts.HashFunc() == 0 { // opts holds a crypto.Hash value, so it can never itself be nil (SA4023)
		opts = crypto.SHA256
	}
	algorithm, err := b.getSigningAlgorithm(attrs, opts)
	if err != nil {
		return err
	}

	// Build verify parameters
	params := azkeys.VerifyParameters{
		Algorithm: &algorithm,
		Digest:    digest,
		Signature: signature,
	}

	// Perform verification
	version, err := b.recordedVersion(ctx, attrs)
	if err != nil {
		return err
	}
	resp, err := b.client.Verify(ctx, attrs.CN, version, params, nil)
	if err != nil {
		return &errs.Wrapped{Msg: "Azure Key Vault verify operation failed", Err: err}
	}

	if resp.Value == nil || !*resp.Value {
		return backend.RejectSignature(ErrSignatureFailed)
	}

	return nil
}

// getKeyParameters converts types.KeyAttributes to Azure Key Vault CreateKeyParameters.
// rsaKeySizes maps an RSA modulus size to the azkeys CreateKeyParameters
// KeySize Azure Key Vault creates for key type RSA ("Key types, algorithms,
// and operations": RSA 2048, 3072 and 4096 bits).
var rsaKeySizes = map[int]int32{
	types.RSAKeySize2048: 2048,
	types.RSAKeySize3072: 3072,
	types.RSAKeySize4096: 4096,
}

// eccCurves maps a NIST curve name to the azkeys CreateKeyParameters Curve
// Azure Key Vault creates for key type EC (azkeys CurveNameP256, P384,
// P521). P-256K is not mapped: pkg/types has no elliptic.Curve for it.
var eccCurves = map[string]azkeys.CurveName{
	"P-256": azkeys.CurveNameP256,
	"P-384": azkeys.CurveNameP384,
	"P-521": azkeys.CurveNameP521,
}

func (b *Backend) getKeyParameters(attrs *types.KeyAttributes) (azkeys.CreateKeyParameters, error) {
	params := azkeys.CreateKeyParameters{}

	switch attrs.KeyAlgorithm {
	case x509.RSA:
		keyType := azkeys.KeyTypeRSA
		params.Kty = &keyType

		requested := types.RSAKeySize2048
		if attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize != 0 {
			requested = attrs.RSAAttributes.KeySize
		}
		keySize, ok := rsaKeySizes[requested]
		if !ok {
			return params, &errs.Detail{Err: ErrInvalidKeySize, Detail: fmt.Sprintf("RSA key size %d", requested)}
		}
		params.KeySize = &keySize

		// Set key operations
		params.KeyOps = []*azkeys.KeyOperation{
			ptrKeyOp(azkeys.KeyOperationSign),
			ptrKeyOp(azkeys.KeyOperationVerify),
		}

	case x509.ECDSA:
		keyType := azkeys.KeyTypeEC
		params.Kty = &keyType

		curveName := "P-256"
		if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
			curveName = types.CurveName(attrs.ECCAttributes.Curve)
		}
		curve, ok := eccCurves[curveName]
		if !ok {
			return params, &errs.Detail{Err: ErrInvalidCurve, Detail: "ECDSA curve " + curveName}
		}
		params.Curve = &curve

		// Set key operations
		params.KeyOps = []*azkeys.KeyOperation{
			ptrKeyOp(azkeys.KeyOperationSign),
			ptrKeyOp(azkeys.KeyOperationVerify),
		}

	default:
		return params, &errs.Detail{Err: ErrUnsupportedKeyType, Detail: attrs.KeyAlgorithm.String()}
	}

	return params, nil
}

// getSigningAlgorithm returns the appropriate Azure Key Vault signing algorithm for the key attributes.
func (b *Backend) getSigningAlgorithm(attrs *types.KeyAttributes, opts crypto.SignerOpts) (azkeys.SignatureAlgorithm, error) {
	// The digest's hash is the one opts names (the crypto.Signer contract);
	// the key's recorded Hash is the fallback, and a listed key carries none.
	hash := attrs.Hash
	if opts != nil && opts.HashFunc() != 0 {
		hash = opts.HashFunc()
	}
	switch attrs.KeyAlgorithm {
	case x509.RSA:
		// Check if PSS options were provided
		if pssOpts, ok := opts.(*rsa.PSSOptions); ok {
			// Use PSS signature algorithm based on hash
			switch pssOpts.Hash {
			case crypto.SHA256:
				return azkeys.SignatureAlgorithmPS256, nil
			case crypto.SHA384:
				return azkeys.SignatureAlgorithmPS384, nil
			case crypto.SHA512:
				return azkeys.SignatureAlgorithmPS512, nil
			default:
				return azkeys.SignatureAlgorithmPS256, nil // Default to PS256
			}
		}
		// Use PKCS#1 v1.5 signature algorithm based on hash (from opts, then attrs, or default to SHA256)
		if hash != 0 {
			switch hash {
			case crypto.SHA256:
				return azkeys.SignatureAlgorithmRS256, nil
			case crypto.SHA384:
				return azkeys.SignatureAlgorithmRS384, nil
			case crypto.SHA512:
				return azkeys.SignatureAlgorithmRS512, nil
			default:
				return azkeys.SignatureAlgorithmRS256, nil
			}
		}
		return azkeys.SignatureAlgorithmRS256, nil // Default to RS256
	case x509.ECDSA:
		// Use ECDSA signature algorithm based on hash
		if hash != 0 {
			switch hash {
			case crypto.SHA256:
				return azkeys.SignatureAlgorithmES256, nil
			case crypto.SHA384:
				return azkeys.SignatureAlgorithmES384, nil
			case crypto.SHA512:
				return azkeys.SignatureAlgorithmES512, nil
			default:
				return azkeys.SignatureAlgorithmES256, nil
			}
		}
		return azkeys.SignatureAlgorithmES256, nil // Default to ES256
	default:
		return "", &errs.Detail{Err: ErrInvalidAlgorithm, Detail: attrs.KeyAlgorithm.String()}
	}
}

// ptrKeyOp returns a pointer to a KeyOperation value.
func ptrKeyOp(op azkeys.KeyOperation) *azkeys.KeyOperation {
	return &op
}

// CreateSecretKey creates a new symmetric secret key in Azure Key Vault.
// This method creates an oct (octet) key type for symmetric encryption operations.
//
// Parameters:
//   - attrs: Key attributes specifying the key name and type
//   - keySize: Key size in bytes (16 for AES-128, 32 for AES-256)
//
// Returns the key ID of the created key, or an error if creation fails.
func (b *Backend) CreateSecretKey(attrs *types.KeyAttributes, keySize int) (string, error) {
	if attrs == nil {
		return "", &errs.Message{Msg: "attributes cannot be nil"}
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return "", err
	}

	// Check if key already exists (idempotent operation)
	b.mu.RLock()
	existingResp, err := b.client.GetKey(ctx, attrs.CN, "", nil)
	b.mu.RUnlock()

	if err == nil && existingResp.Key != nil && existingResp.Key.KID != nil {
		// Key already exists, return its ID
		return string(*existingResp.Key.KID), nil
	}

	// Create symmetric key parameters
	keyType := azkeys.KeyTypeOct
	keySizeInt32 := int32(keySize * 8) // Convert bytes to bits

	params := azkeys.CreateKeyParameters{
		Kty:     &keyType,
		KeySize: &keySizeInt32,
		KeyOps: []*azkeys.KeyOperation{
			ptrKeyOp(azkeys.KeyOperationEncrypt),
			ptrKeyOp(azkeys.KeyOperationDecrypt),
			ptrKeyOp(azkeys.KeyOperationWrapKey),
			ptrKeyOp(azkeys.KeyOperationUnwrapKey),
		},
	}

	// Create the key
	resp, err := b.client.CreateKey(ctx, attrs.CN, params, nil)
	if err != nil {
		return "", &errs.Wrapped{Msg: "failed to create symmetric key in Azure Key Vault", Err: err}
	}

	if resp.Key == nil || resp.Key.KID == nil {
		return "", &errs.Message{Msg: "invalid response from Azure Key Vault"}
	}

	keyID := *resp.Key.KID

	// Store metadata. See the identical comment in CreateKey: key_type must
	// be attrs.KeyType.String(), not the raw KeyType value.
	metadata := map[string]interface{}{
		"key_id":    keyID,
		"key_type":  attrs.KeyType.String(),
		"cn":        attrs.CN,
		"key_size":  keySize,
		"symmetric": true,
	}

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return string(keyID), &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, metadataBytes); err != nil {
		return string(keyID), &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}

	return string(keyID), nil
}

// Type returns the backend type identifier.
func (b *Backend) Type() types.BackendType {
	return backend.BackendTypeAzureKV
}

// GenerateKey generates a new private key with the given attributes.
// For Azure Key Vault, this creates a new key and stores metadata.
func (b *Backend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "attributes cannot be nil"}
	}

	// Create the Azure Key Vault key
	keyID, err := b.CreateKey(attrs)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create Azure Key Vault key", Err: err}
	}

	// For Azure Key Vault, we don't return the actual private key material (it stays in the vault)
	// Instead, we return a reference that can be used via Signer/Decrypter
	// Log the key ID for debugging purposes
	fmt.Printf("azurekv: generated key %s (private key material remains in vault)\n", keyID)

	// Return nil for private key since it's not extractable from Azure Key Vault
	// Callers should use Signer() or Decrypter() instead
	return nil, nil
}

// GetKey retrieves an existing private key by its attributes.
// For Azure Key Vault, this verifies the key exists and returns a reference.
func (b *Backend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "attributes cannot be nil"}
	}

	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	// Check if metadata exists
	exists, err := storage.KeyExists(ctx, b.config.KeyStorage, attrs.CN)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to check key existence", Err: err}
	}
	if !exists {
		return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
	}

	// Verify key exists in Azure Key Vault. Only an HTTP 404 -- Key Vault's
	// signal that the key genuinely does not exist -- is reported as
	// ErrKeyNotFound. Any other failure (throttling, a transport fault, an
	// RBAC/authorization denial) must not be conflated with "no key yet":
	// getOrGenerateCAKey relies on that distinction to decide whether
	// generating a replacement key is safe.
	if _, _, err := b.lookupKey(ctx, attrs); err != nil {
		return nil, err
	}

	// Return nil for private key since it's not extractable from Azure Key Vault
	// Callers should use Signer() or Decrypter() instead
	return nil, nil
}

// GetSignerByID retrieves a crypto.Signer for the specified key by name.
func (b *Backend) GetSignerByID(keyID string) (crypto.Signer, error) {
	attrs := &types.KeyAttributes{
		CN:        keyID,
		KeyType:   backend.KEY_TYPE_SIGNING,
		StoreType: backend.STORE_AZUREKV,
	}
	key, err := b.GetKey(context.Background(), attrs)
	if err != nil {
		return nil, err
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("key %s does not implement crypto.Signer", keyID)}
	}
	return signer, nil
}

// GetDecrypterByID retrieves a crypto.Decrypter for the specified key by name.
func (b *Backend) GetDecrypterByID(keyID string) (crypto.Decrypter, error) {
	attrs := &types.KeyAttributes{
		CN:        keyID,
		KeyType:   backend.KEY_TYPE_ENCRYPTION,
		StoreType: backend.STORE_AZUREKV,
	}
	key, err := b.GetKey(context.Background(), attrs)
	if err != nil {
		return nil, err
	}
	decrypter, ok := key.(crypto.Decrypter)
	if !ok {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("key %s does not implement crypto.Decrypter", keyID)}
	}
	return decrypter, nil
}

// DeleteKey removes a key identified by its attributes.
func (b *Backend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	return b.Delete(attrs)
}

// ListKeys returns attributes for all keys managed by this backend.
func (b *Backend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	var allKeys []*types.KeyAttributes

	// List all key CNs from persisted metadata.
	// We rely on metadata since Azure Key Vault ListKeys requires pagination
	// and metadata provides the key type information we need.
	cns, err := storage.ListKeys(ctx, b.config.KeyStorage)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to list keys", Err: err}
	}

	// Reconstruct KeyAttributes from each key's metadata.
	for _, cn := range cns {
		metadataBytes, err := storage.GetKey(ctx, b.config.KeyStorage, cn)
		if err != nil {
			continue // Skip a CN whose metadata disappeared between List and Get
		}

		var metadata map[string]interface{}
		if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
			continue // Skip invalid metadata
		}

		attrs := &types.KeyAttributes{
			CN: cn,
		}

		// Extract key type
		if keyTypeStr, ok := metadata["key_type"].(string); ok {
			attrs.KeyType = types.ParseKeyType(keyTypeStr)
		}

		// Extract key algorithm
		if algorithmStr, ok := metadata["algorithm"].(string); ok {
			// Convert string to x509.PublicKeyAlgorithm using the types package
			if algo, exists := types.AvailableKeyAlgorithms()[algorithmStr]; exists {
				attrs.KeyAlgorithm = algo
			}
			// A symmetric key's metadata names its AEAD (GenerateSymmetricKey),
			// which the service reads to meter the key's encryptions.
			if symmetric, _ := metadata["symmetric"].(bool); symmetric {
				attrs.SymmetricAlgorithm = types.SymmetricAlgorithm(algorithmStr)
			}
		}

		// Set store type
		attrs.StoreType = backend.STORE_AZUREKV

		// Exportable is unconditionally false and Sensitive is unconditionally
		// true for every key this backend enumerates (go-xkms#932).
		// Capabilities().Export is false unconditionally, and
		// ExportKey/ExportKeyMaterial (azurekv_importexport.go) both refuse
		// every key with backend.ErrNotSupported regardless of policy: Azure
		// Key Vault exposes no API to release private key material for any
		// key this backend manages, generated or imported, so Exportable=true
		// would be a promise this backend cannot keep.
		attrs.Exportable = false
		attrs.Sensitive = true

		allKeys = append(allKeys, attrs)
	}

	return allKeys, nil
}

// azurekvSigner implements crypto.Signer using Azure Key Vault. It pins the
// key version resolved when the Signer was constructed, so Public() always
// matches the exact version Sign() uses even if the key is rotated later.
type azurekvSigner struct {
	backend   *Backend
	attrs     *types.KeyAttributes
	publicKey crypto.PublicKey
	version   string
}

// KeyStore names the store that holds the key, Azure Key Vault, so pkg/image
// (image.KMSSigner) accepts this signer as a KMS key.
func (s *azurekvSigner) KeyStore() types.StoreType {
	return types.StoreAzureKV
}

// KMSKey returns the backend's proof of the store that holds the key,
// with this signer as the one that signs (image.KMSSigner).
func (s *azurekvSigner) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(s.KeyStore(), s)
}

// azurekvDecrypter implements crypto.Decrypter using Azure Key Vault. It
// pins the key version resolved when the Decrypter was constructed, so
// Public() always matches the exact version Decrypt() uses even if the key
// is rotated later.
type azurekvDecrypter struct {
	backend   *Backend
	attrs     *types.KeyAttributes
	publicKey crypto.PublicKey
	version   string
}

// resolveKeyVersion returns the version identifier of the key attrs names:
// the one its record names for a TLS key (recordedVersion), else the one
// parsed from the key identifier (KID) Azure Key Vault reports for the latest
// version. Callers that must stay pinned to a specific version
// regardless of later rotations (Signer and Decrypter) resolve it once at
// construction and pass it explicitly on every subsequent operation instead
// of the empty string, which Azure would otherwise resolve to whatever is
// latest at call time.
//
// As with GetKey, only an HTTP 404 -- Key Vault's signal that the key
// genuinely does not exist -- is reported as ErrKeyNotFound. Any other
// failure (throttling, a transport fault, an RBAC/authorization denial)
// becomes ErrKeyRetrievalFailed so it is never conflated with "no key yet".
func (b *Backend) resolveKeyVersion(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	resp, version, err := b.lookupKey(ctx, attrs)
	if err != nil || version != "" {
		return version, err
	}
	if resp.Key == nil || resp.Key.KID == nil {
		return "", &errs.Detail{Err: ErrKeyNotFound, Detail: attrs.CN}
	}
	return parseKeyVersion(*resp.Key.KID)
}

// lookupKey asks Key Vault for the key attrs names, in the version its record
// binds it to, which it returns, or in the latest one. A key that is there
// without the recorded version is not a missing key: it is an
// ErrKeyRetrievalFailed, so that nobody makes or takes another one for it.
func (b *Backend) lookupKey(ctx context.Context, attrs *types.KeyAttributes) (azkeys.GetKeyResponse, string, error) {
	version, err := b.recordedVersion(ctx, attrs)
	if err != nil {
		return azkeys.GetKeyResponse{}, "", err
	}
	resp, err := b.client.GetKey(ctx, attrs.CN, version, nil)
	if err == nil {
		return resp, version, nil
	}
	failed := &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to get key: %v", err)}
	if !isNotFound(err) {
		return azkeys.GetKeyResponse{}, "", failed
	}
	if version != "" {
		if _, latestErr := b.client.GetKey(ctx, attrs.CN, "", nil); !isNotFound(latestErr) {
			failed.Detail = fmt.Sprintf("version %s of key %s, which its record names: %v", version, attrs.CN, err)
			return azkeys.GetKeyResponse{}, "", failed
		}
	}
	return azkeys.GetKeyResponse{}, "", &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("failed to get key: %v", err)}
}

// isNotFound reports whether err is Key Vault's answer that there is no such
// key or version.
func isNotFound(err error) bool {
	var respErr *azcore.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound
}

// recordedVersion returns the key version the record of a TLS key names, and
// "", which stands for the latest one, for any other key and for one without
// a record. A TLS key has a certificate for that one version, and whoever may
// write to the vault can add a version under the same name: the latest may be
// another deployment's. A record of a TLS key that names no version is
// refused, as nothing tells which one is meant.
func (b *Backend) recordedVersion(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	version, _, err := b.readRecordedVersion(ctx, attrs)
	return version, err
}

// readRecordedVersion is recordedVersion that also returns the record as it
// was read.
func (b *Backend) readRecordedVersion(ctx context.Context, attrs *types.KeyAttributes) (string, []byte, error) {
	data, err := storage.GetKey(ctx, b.config.KeyStorage, attrs.CN)
	if errors.Is(err, storage.ErrNotFound) {
		return "", nil, nil
	}
	if err != nil {
		return "", nil, &errs.Joined{Lead: ErrMetadataStorage, Detail: attrs.CN, Cause: err}
	}
	var record struct {
		KeyID   string `json:"key_id"`
		KeyType string `json:"key_type"`
	}
	// What cannot be read as a record names no key type and no version.
	_ = json.Unmarshal(data, &record)
	if record.KeyType != types.KeyTypeTLS.String() && attrs.KeyType != types.KeyTypeTLS {
		return "", data, nil
	}
	version, err := parseKeyVersion(azkeys.ID(record.KeyID))
	if err != nil {
		return "", nil, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: "record of TLS key " + attrs.CN, Cause: err}
	}
	return version, data, nil
}

// recordVersion makes the record of attrs name kid if it still is observed,
// the record the rotation that made kid started from. Another process may have
// rotated the key in between, and its version is not replaced by this one: the
// record stays as that rotation wrote it and this one fails. A storage without
// guarded writes cannot tell, so there only the rotation lock of this process
// keeps the order.
func (b *Backend) recordVersion(ctx context.Context, attrs *types.KeyAttributes, observed []byte, kid azkeys.ID) error {
	var metadata map[string]any
	if err := json.Unmarshal(observed, &metadata); err != nil {
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: attrs.CN, Cause: err}
	}
	metadata["key_id"] = kid
	data, err := json.Marshal(metadata)
	if err != nil {
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: attrs.CN, Cause: err}
	}
	if swapper, ok := b.config.KeyStorage.(storage.CompareAndSwapper); ok && storage.GuardedWritesUsable(b.config.KeyStorage) {
		swapped, _, err := swapper.CompareAndSwap(ctx, storage.KeyPath(attrs.CN), observed, data)
		if err != nil {
			return &errs.Joined{Lead: ErrMetadataStorage, Detail: attrs.CN, Cause: err}
		}
		if !swapped {
			return &errs.Detail{Err: ErrMetadataStorage, Detail: fmt.Sprintf("the record of %s changed during its rotation and does not name the new version %s", attrs.CN, kid)}
		}
		return nil
	}
	if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, data); err != nil {
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: attrs.CN, Cause: err}
	}
	return nil
}

// parseKeyVersion extracts the version segment from an Azure Key Vault key
// identifier, which has the form
// "https://{vault}.vault.azure.net/keys/{name}/{version}".
func parseKeyVersion(kid azkeys.ID) (string, error) {
	s := string(kid)
	idx := strings.LastIndex(s, "/")
	if idx < 0 || idx == len(s)-1 {
		return "", &errs.Detail{Err: ErrInvalidKeyID, Detail: s}
	}
	return s[idx+1:], nil
}

// Signer returns a crypto.Signer for the key identified by attrs.
func (b *Backend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "attributes cannot be nil"}
	}

	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	// Resolve the current key version and pin the signer to it, so Public()
	// always matches the exact version Sign() uses even if the key is
	// rotated later.
	version, err := b.resolveKeyVersion(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Get the public key for that exact version
	pubKeyBytes, err := b.client.GetPublicKey(ctx, attrs.CN, version)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get public key", Err: err}
	}

	// Parse the public key from PEM
	publicKey, err := parsePublicKey(pubKeyBytes)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse public key", Err: err}
	}

	return &azurekvSigner{
		backend:   b,
		attrs:     attrs,
		publicKey: publicKey,
		version:   version,
	}, nil
}

// Decrypter returns a crypto.Decrypter for the key identified by attrs.
func (b *Backend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "attributes cannot be nil"}
	}

	// Only RSA keys support decryption in Azure Key Vault
	if attrs.KeyAlgorithm != x509.RSA {
		return nil, &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: "only RSA keys support decryption"}
	}

	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	// Resolve the current key version and pin the decrypter to it, so
	// Public() always matches the exact version Decrypt() uses even if the
	// key is rotated later.
	version, err := b.resolveKeyVersion(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Get the public key for that exact version
	pubKeyBytes, err := b.client.GetPublicKey(ctx, attrs.CN, version)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to get public key", Err: err}
	}

	// Parse the public key from PEM
	publicKey, err := parsePublicKey(pubKeyBytes)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse public key", Err: err}
	}

	return &azurekvDecrypter{
		backend:   b,
		attrs:     attrs,
		publicKey: publicKey,
		version:   version,
	}, nil
}

// RotateKey rotates/updates a key identified by attrs.
// For Azure Key Vault, this uses the RotateKey API to create a new key version.
// The record of a TLS key, which is used in the version its record names, then
// names the new one.
func (b *Backend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return &errs.Message{Msg: "attributes cannot be nil"}
	}

	if err := b.initClient(ctx); err != nil {
		return err
	}

	// One rotation of a key at a time in this process, up to the write of its
	// record: of two, the one that rotates last also writes last.
	locks := b.locks
	if locks == nil {
		locks = rotationLocks
	}
	held, err := locks.Lock(ctx, b.config.VaultURL+"\x00"+attrs.CN)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to lock the rotation of " + attrs.CN, Err: err}
	}
	defer func() { _ = held.Unlock(ctx) }()

	bound, observed, err := b.readRecordedVersion(ctx, attrs)
	if err != nil {
		return err
	}

	// Rotate the key using Azure Key Vault's RotateKey API
	resp, err := b.client.RotateKey(ctx, attrs.CN, nil)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to rotate key", Err: err}
	}
	if bound == "" {
		return nil
	}
	if resp.Key == nil || resp.Key.KID == nil {
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: "the rotation of " + attrs.CN + " names no new version"}
	}
	return b.recordVersion(ctx, attrs, observed, *resp.Key.KID)
}

// Public returns the public key corresponding to the Azure Key Vault signing key.
func (s *azurekvSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs the given digest using Azure Key Vault.
// The digest must be pre-hashed according to the key's hash algorithm.
// Supports both PKCS#1 v1.5 and PSS padding via opts parameter.
func (s *azurekvSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	ctx := context.Background()
	if err := s.backend.initClient(ctx); err != nil {
		return nil, err
	}

	// An ECDSA request takes its algorithm from the key's curve: a raw one
	// (no named hash) checks the digest size, a hashed one checks the hash.
	// Otherwise the algorithm follows the key attributes and opts (which
	// detects PSS).
	var algorithm azkeys.SignatureAlgorithm
	var err error
	if ecPub, ok := s.publicKey.(*ecdsa.PublicKey); ok && (opts == nil || opts.HashFunc() == 0) {
		algorithm, err = rawECDSAAlgorithm(ecPub, len(digest))
	} else if ok {
		if err = checkSignerHash(opts); err == nil {
			algorithm, err = hashedECDSAAlgorithm(ecPub, opts.HashFunc())
		}
	} else if err = checkSignerHash(opts); err == nil {
		algorithm, err = s.backend.getSigningAlgorithm(s.attrs, opts)
	}
	if err != nil {
		return nil, err
	}

	// Build sign parameters
	params := azkeys.SignParameters{
		Algorithm: &algorithm,
		Value:     digest,
	}

	// Sign against the version pinned at construction, not the latest
	// version, so this call always uses the same key whose public half
	// Public() reports.
	resp, err := s.backend.client.Sign(ctx, s.attrs.CN, s.version, params, nil)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "Azure Key Vault sign operation failed", Err: err}
	}

	// Azure returns ECDSA signatures as IEEE-P1363 r‖s; crypto.Signer requires
	// ASN.1 DER. Normalize so the key works as an x509/SSH signer.
	if _, ok := s.publicKey.(*ecdsa.PublicKey); ok {
		return ecdsaResultToDER(resp.Result, algorithm)
	}
	return resp.Result, nil
}

// rawECDSAAlgorithms pairs each curve Azure Key Vault supports with the one
// signature algorithm Key Vault accepts for it, and that algorithm's digest
// size.
var rawECDSAAlgorithms = map[string]struct {
	algorithm  azkeys.SignatureAlgorithm
	digestSize int
	hash       crypto.Hash
}{
	elliptic.P256().Params().Name: {azkeys.SignatureAlgorithmES256, 32, crypto.SHA256},
	elliptic.P384().Params().Name: {azkeys.SignatureAlgorithmES384, 48, crypto.SHA384},
	elliptic.P521().Params().Name: {azkeys.SignatureAlgorithmES512, 64, crypto.SHA512},
}

// checkSignerHash refuses a digest made with a hash Key Vault has no
// signature algorithm for (SHA-256, SHA-384 and SHA-512 only), so the
// signer never signs it as a different hash.
func checkSignerHash(opts crypto.SignerOpts) error {
	if opts == nil {
		return nil
	}
	switch h := opts.HashFunc(); h {
	case 0, crypto.SHA256, crypto.SHA384, crypto.SHA512:
		return nil
	default:
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("Azure Key Vault cannot sign a %s digest", h)}
	}
}

// rawECDSAAlgorithm resolves the Key Vault algorithm for a raw ECDSA signature
// (a caller-built digest with no named hash, PKCS#11's CKM_ECDSA). Key Vault
// signs the digest it is given and does not hash it, so the signature is over
// exactly the caller's bytes; but it accepts only the curve's paired algorithm
// and only a digest of that algorithm's size. A digest of any other length is
// refused with ErrRawECDSADigestUnsupported rather than sent to fail remotely.
func rawECDSAAlgorithm(pub *ecdsa.PublicKey, digestLen int) (azkeys.SignatureAlgorithm, error) {
	pair, ok := rawECDSAAlgorithms[pub.Curve.Params().Name]
	if !ok {
		return "", &errs.Detail{Err: ErrInvalidCurve, Detail: pub.Curve.Params().Name}
	}
	if digestLen != pair.digestSize {
		return "", &errs.Detail{
			Err:    ErrRawECDSADigestUnsupported,
			Detail: fmt.Sprintf("%s signs a %d-byte digest; got %d bytes", pair.algorithm, pair.digestSize, digestLen),
		}
	}
	return pair.algorithm, nil
}

// hashedECDSAAlgorithm returns the Key Vault algorithm for a digest made
// with hash on pub's curve. Key Vault pairs each curve with one hash
// (ES256/P-256/SHA-256, ES384/P-384/SHA-384, ES512/P-521/SHA-512), so the
// algorithm follows the key, not the attributes (which the SSH provider
// leaves without a hash), and a hash of another size is refused before a
// request is sent.
func hashedECDSAAlgorithm(pub *ecdsa.PublicKey, hash crypto.Hash) (azkeys.SignatureAlgorithm, error) {
	pair, ok := rawECDSAAlgorithms[pub.Curve.Params().Name]
	if !ok {
		return "", &errs.Detail{Err: ErrInvalidCurve, Detail: pub.Curve.Params().Name}
	}
	if hash != pair.hash {
		return "", &errs.Detail{
			Err:    ErrInvalidAlgorithm,
			Detail: fmt.Sprintf("%s signs a %s digest; got %s", pair.algorithm, pair.hash, hash),
		}
	}
	return pair.algorithm, nil
}

// Public returns the public key corresponding to the Azure Key Vault decryption key.
func (d *azurekvDecrypter) Public() crypto.PublicKey {
	return d.publicKey
}

// Decrypt decrypts the given ciphertext using Azure Key Vault.
// The opts parameter specifies the decryption options (e.g., OAEP padding).
func (d *azurekvDecrypter) Decrypt(rand io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	ctx := context.Background()
	if err := d.backend.initClient(ctx); err != nil {
		return nil, err
	}

	// Determine encryption algorithm based on opts
	// Default to RSA-OAEP with SHA-256
	algorithm := azkeys.EncryptionAlgorithmRSAOAEP256

	// Check if OAEP options are provided
	if oaepOpts, ok := opts.(*rsa.OAEPOptions); ok && oaepOpts != nil {
		// Use OAEP with the specified hash
		switch oaepOpts.Hash {
		case crypto.SHA1:
			algorithm = azkeys.EncryptionAlgorithmRSAOAEP
		case crypto.SHA256:
			algorithm = azkeys.EncryptionAlgorithmRSAOAEP256
		default:
			return nil, &errs.Message{Msg: fmt.Sprintf("unsupported OAEP hash algorithm: %v", oaepOpts.Hash)}
		}
	} else if opts == nil {
		// If opts is nil, use PKCS#1 v1.5 padding (legacy/compatibility mode)
		algorithm = azkeys.EncryptionAlgorithmRSA15
	}
	// Otherwise, keep default OAEP256

	// Build decrypt parameters
	params := azkeys.KeyOperationParameters{
		Algorithm: &algorithm,
		Value:     ciphertext,
	}

	// Decrypt against the version pinned at construction, not the latest
	// version, so this call always uses the same key whose public half
	// Public() reports.
	resp, err := d.backend.client.Decrypt(ctx, d.attrs.CN, d.version, params, nil)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "Azure Key Vault decrypt operation failed", Err: err}
	}

	return resp.Result, nil
}

// jwkToPublicKey converts an Azure Key Vault JWK to a crypto.PublicKey
func jwkToPublicKey(jwk *azkeys.JSONWebKey) (crypto.PublicKey, error) {
	if jwk == nil {
		return nil, &errs.Message{Msg: "JWK is nil"}
	}

	// Check key type
	if jwk.Kty == nil {
		return nil, &errs.Message{Msg: "key type is nil"}
	}

	switch *jwk.Kty {
	case azkeys.KeyTypeRSA, azkeys.KeyTypeRSAHSM:
		// RSA key
		if jwk.N == nil || jwk.E == nil {
			return nil, &errs.Message{Msg: "RSA key missing N or E"}
		}

		// Convert modulus and exponent from base64url bytes to big.Int
		pubKey := &rsa.PublicKey{
			N: new(big.Int).SetBytes(jwk.N),
		}

		// E is typically 65537 (0x010001) which is 3 bytes
		eInt := new(big.Int).SetBytes(jwk.E)
		if !eInt.IsInt64() {
			return nil, &errs.Message{Msg: "RSA exponent too large"}
		}
		pubKey.E = int(eInt.Int64())

		return pubKey, nil

	case azkeys.KeyTypeEC, azkeys.KeyTypeECHSM:
		// ECDSA key
		if jwk.X == nil || jwk.Y == nil || jwk.Crv == nil {
			return nil, &errs.Message{Msg: "EC key missing X, Y, or Crv"}
		}

		var curve elliptic.Curve
		switch *jwk.Crv {
		case azkeys.CurveNameP256:
			curve = elliptic.P256()
		case azkeys.CurveNameP384:
			curve = elliptic.P384()
		case azkeys.CurveNameP521:
			curve = elliptic.P521()
		default:
			return nil, &errs.Message{Msg: fmt.Sprintf("unsupported curve: %v", *jwk.Crv)}
		}

		pubKey := &ecdsa.PublicKey{
			Curve: curve,
			X:     new(big.Int).SetBytes(jwk.X), //nolint:staticcheck // SA1019: jwk.X/Y are Azure Key Vault's JWK wire coordinates; crypto/ecdh migration is a separate, behavior-sensitive change
			Y:     new(big.Int).SetBytes(jwk.Y), //nolint:staticcheck // SA1019: see X above
		}

		return pubKey, nil

	default:
		return nil, &errs.Message{Msg: fmt.Sprintf("unsupported key type: %v", *jwk.Kty)}
	}
}

// parsePublicKey parses a public key from PEM or DER format.
func parsePublicKey(pubKeyBytes []byte) (crypto.PublicKey, error) {
	// Try to parse as PEM first
	block, _ := pem.Decode(pubKeyBytes)
	if block != nil {
		pubKeyBytes = block.Bytes
	}

	// Parse PKIX public key
	publicKey, err := x509.ParsePKIXPublicKey(pubKeyBytes)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse public key", Err: err}
	}

	return publicKey, nil
}

// AdoptKey takes back a Key Vault key whose metadata record was lost, for a
// key under external custody. It finds the key by its name (attrs.CN),
// checks that it is enabled and of the expected type, size or curve, and
// writes the record CreateKey would have written. It never creates a key:
// with no key under the name it returns backend.ErrKeyNotFound, and a key of
// another algorithm, size or curve is refused with ErrAdoptedKeyMismatch. A
// record that is there, or that another node writes in the meantime, is kept.
func (b *Backend) AdoptKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "attributes cannot be nil"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.initClient(ctx); err != nil {
		return err
	}

	exists, err := storage.KeyExists(ctx, b.config.KeyStorage, attrs.CN)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to check key existence", Err: err}
	}
	if exists {
		return nil
	}

	params, err := b.getKeyParameters(attrs)
	if err != nil {
		return err
	}

	resp, err := b.client.GetKey(ctx, attrs.CN, "", nil)
	if err != nil {
		var respErr *azcore.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound {
			return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("failed to get key: %v", err)}
		}
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to get key: %v", err)}
	}
	if resp.Key == nil || resp.Key.KID == nil {
		return &errs.Message{Msg: "invalid response from Azure Key Vault"}
	}
	if resp.Attributes != nil && resp.Attributes.Enabled != nil && !*resp.Attributes.Enabled {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s is disabled", attrs.CN)}
	}

	// The record names the version that is checked here, whatever becomes the
	// latest one in between.
	version, err := parseKeyVersion(*resp.Key.KID)
	if err != nil {
		return err
	}
	pubKeyBytes, err := b.client.GetPublicKey(ctx, attrs.CN, version)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to get public key", Err: err}
	}
	publicKey, err := parsePublicKey(pubKeyBytes)
	if err != nil {
		return err
	}
	switch pub := publicKey.(type) {
	case *rsa.PublicKey:
		if params.Kty == nil || *params.Kty != azkeys.KeyTypeRSA || params.KeySize == nil || pub.N.BitLen() != int(*params.KeySize) {
			return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s is RSA-%d", attrs.CN, pub.N.BitLen())}
		}
	case *ecdsa.PublicKey:
		if params.Kty == nil || *params.Kty != azkeys.KeyTypeEC || params.Curve == nil || pub.Curve.Params().Name != string(*params.Curve) {
			return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s is ECDSA %s", attrs.CN, pub.Curve.Params().Name)}
		}
	default:
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s has public key type %T", attrs.CN, publicKey)}
	}

	metadata := map[string]interface{}{
		"key_id":    *resp.Key.KID,
		"key_type":  attrs.KeyType.String(),
		"cn":        attrs.CN,
		"algorithm": attrs.KeyAlgorithm.String(),
	}
	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}
	stored, err := storage.SaveKeyIfAbsent(ctx, b.config.KeyStorage, attrs.CN, metadataBytes)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}
	if stored {
		return nil
	}
	// Another node adopted the key first, maybe in another version, and may
	// have a certificate for it by now: its record stands, if it can be read.
	if _, err := storage.GetKey(ctx, b.config.KeyStorage, attrs.CN); err != nil {
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: attrs.CN, Cause: err}
	}
	_, err = b.recordedVersion(ctx, attrs)
	return err
}
