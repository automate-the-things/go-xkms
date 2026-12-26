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
	"crypto/sha256"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"maps"
	"math/big"
	"net/http"
	"reflect"
	"slices"
	"strings"
	"sync"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/Azure/azure-sdk-for-go/sdk/azcore"
	"github.com/Azure/azure-sdk-for-go/sdk/azidentity"
	"github.com/Azure/azure-sdk-for-go/sdk/security/keyvault/azkeys"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/backend/importtoken"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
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

// keyTagUpdater is the optional part of a KeyVaultClient that changes a key
// version's tags. AdoptKey writes the owner tags with it and RotateKey
// writes them on a new version that lacks them; a client without it is
// refused those operations with backend.ErrNotSupported before anything
// changes, and keeps every other operation.
type keyTagUpdater interface {
	UpdateKey(ctx context.Context, name string, version string, parameters azkeys.UpdateKeyParameters, options *azkeys.UpdateKeyOptions) (azkeys.UpdateKeyResponse, error)
}

// The Key Vault client go-xkms builds always updates key tags.
var _ keyTagUpdater = (*realKeyVaultClient)(nil)

// keyTagUpdater returns the client's keyTagUpdater, or backend.ErrNotSupported
// naming op when the client has none.
func (b *Backend) keyTagUpdater(op string) (keyTagUpdater, error) {
	u, ok := b.client.(keyTagUpdater)
	if !ok {
		return nil, &errs.Detail{Err: backend.ErrNotSupported, Detail: fmt.Sprintf("%s: the Key Vault client cannot update key tags", op)}
	}
	return u, nil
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

func (r *realKeyVaultClient) UpdateKey(ctx context.Context, name string, version string, parameters azkeys.UpdateKeyParameters, options *azkeys.UpdateKeyOptions) (azkeys.UpdateKeyResponse, error) {
	return r.Client.UpdateKey(ctx, name, version, parameters, options)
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
	// keysOnly marks a backend built over an injected keys client alone
	// (NewBackendWithClient): it has no secrets namespace to consult.
	keysOnly bool
	// untagged holds, per tenant and CN, the vault name and version of a
	// rotation whose owner tags failed to be written (pendingRotation).
	untagged sync.Map
	mu       sync.RWMutex // guards client/secretsClient initialization
}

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
//
// The backend has no secrets client, so it cannot check the secrets
// namespace that shares each name with the Keys API. Every operation that
// needs that check (a create, an import, a metadata record read or write)
// is refused with ErrUnsupportedOperation (go-xkms#3292); use
// NewBackendWithClients to inject both clients.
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
		keysOnly:     true,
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

	if b.hasServicePrincipal() {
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
		client, err = azkeys.NewClient(b.config.VaultURL, cred, nil)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to create Azure Key Vault client", Err: err}
		}
	} else {
		// Use DefaultAzureCredential for managed identity or other auth methods
		credOptions := &azidentity.DefaultAzureCredentialOptions{
			AdditionallyAllowedTenants: []string{"*"},
		}
		cred, err := azidentity.NewDefaultAzureCredential(credOptions)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to create Azure credential", Err: err}
		}

		// Create Azure Key Vault client
		client, err = azkeys.NewClient(b.config.VaultURL, cred, nil)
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
	// RotateKey makes a new key version and never deletes the key it
	// rotates. A symmetric key held in a secret is refused rotation.
	caps.KeyRotation = true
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
		// The record is the caller's own: its name carries the owner hash
		// (go-xkms#3292), and the vault object of the name, if any, is the
		// caller's too; the system tenant is checked like any other.
		if err := b.checkRecordOwner(ctx, attrs); err != nil {
			return nil, err
		}
		data, err := b.getRecord(ctx, vaultName(attrs))
		if err != nil {
			return nil, &errs.Detail{Err: backend.ErrFileNotFound, Detail: attrs.CN}
		}
		return data, nil
	}

	// For public key extensions, retrieve from Azure Key Vault
	if extension == backend.FSEXT_PUBLIC_PKCS1 || extension == backend.FSEXT_PUBLIC_PEM {
		// Another tenant's public key is refused (go-xkms#3322).
		name, version, err := b.checkTenantVersion(ctx, attrs)
		if err != nil {
			return nil, err
		}
		pubKey, err := b.client.GetPublicKey(ctx, name, version)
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

	// The record Save writes is the one every tenant check trusts
	// (go-xkms#3322).
	if err := b.checkSave(ctx, attrs, data); err != nil {
		return err
	}

	// Check if metadata already exists
	if !overwrite {
		exists, err := storage.KeyExists(ctx, b.config.KeyStorage, vaultName(attrs))
		if err != nil {
			return &errs.Wrapped{Msg: "failed to check key existence", Err: err}
		}
		if exists {
			return &errs.Detail{Err: ErrKeyAlreadyExists, Detail: attrs.CN}
		}
	}

	// Store metadata
	if err := storage.SaveKey(ctx, b.config.KeyStorage, vaultName(attrs), data); err != nil {
		return &errs.Wrapped{Msg: "failed to store metadata", Err: err}
	}

	return nil
}

// getRecord reads the metadata record stored under name. The file and
// Pebble stores answer an absent key with no data and no error
// (pkg/storage/constructors.go); getRecord answers it with
// storage.ErrNotFound, as the memory store does, so every decision on an
// absent record (an unfinished adoption, a tenant's first Save) is the same
// on every store.
func (b *Backend) getRecord(ctx context.Context, name string) ([]byte, error) {
	data, err := storage.GetKey(ctx, b.config.KeyStorage, name)
	if err == nil && data == nil {
		return nil, fmt.Errorf("azurekv: no record for %q: %w", name, storage.ErrNotFound)
	}
	return data, err
}

// checkSave refuses a Save of data as the metadata record of attrs that
// would change whose key the record lists it as (go-xkms#3292): the record
// is the caller's own (its name carries the owner hash) and only a cache for
// ListKeys, but only key creation writes its tenant_id and tenant_bound.
// From a tenant, data that is not a JSON object is refused as well.
func (b *Backend) checkSave(ctx context.Context, attrs *types.KeyAttributes, data []byte) error {
	// A tenant writes a record only for a key or secret it owns in the
	// vault: the owner is read from the object, never from the record.
	if attrs.TenantID != "" {
		if err := b.checkSaveOwner(ctx, attrs); err != nil {
			return err
		}
	} else if err := b.checkRecordOwner(ctx, attrs); err != nil {
		return err
	}
	previous := map[string]interface{}{}
	stored, err := b.getRecord(ctx, vaultName(attrs))
	switch {
	case err == nil:
		var metadata map[string]interface{}
		if json.Unmarshal(stored, &metadata) == nil && metadata != nil {
			previous = metadata
		}
	case !errors.Is(err, storage.ErrNotFound):
		return &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to read key metadata for %q", attrs.CN), Cause: err}
	case attrs.TenantID != "":
		// No record yet: the binding a tenant's record must carry is the
		// one the vault object's owner tags just verified, so the record
		// is never listed under another tenant or the system tenant.
		bindTenant(previous, attrs.TenantID)
	}

	var next map[string]interface{}
	if json.Unmarshal(data, &next) != nil || next == nil {
		if attrs.TenantID != "" {
			return &errs.Detail{Err: ErrKeyTenantMismatch, Detail: fmt.Sprintf("a tenant's metadata record for %q must be a JSON object", attrs.CN)}
		}
		next = map[string]interface{}{}
	}
	for _, field := range []string{tenantIDField, tenantBoundField} {
		was, hadField := previous[field]
		is, hasField := next[field]
		if hadField != hasField || !reflect.DeepEqual(was, is) {
			return &errs.Detail{Err: ErrKeyTenantMismatch, Detail: fmt.Sprintf("Save may not set or change the %s of key %q", field, attrs.CN)}
		}
	}
	return nil
}

// checkSaveOwner returns nil when the caller owns a key or a secret of the
// name in the vault, the owner's typed error when the object of the name
// is not the caller's, and ErrKeyNotFound when there is none.
func (b *Backend) checkSaveOwner(ctx context.Context, attrs *types.KeyAttributes) error {
	_, found, err := b.ownedKey(ctx, attrs)
	if err != nil || found {
		return err
	}
	_, _, found, err = b.ownedSecret(ctx, attrs)
	if err != nil {
		return err
	}
	if !found {
		return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("Save: no key or secret %q of the caller's", attrs.CN)}
	}
	return nil
}

// checkRecordOwner refuses a metadata record read or write for attrs when a
// vault key or secret of the name is not the caller's: the owner check Signer
// applies, for the system tenant too (go-xkms#3292). With no object of the
// name the record stands on its name, which carries the owner hash.
func (b *Backend) checkRecordOwner(ctx context.Context, attrs *types.KeyAttributes) error {
	_, found, err := b.ownedKey(ctx, attrs)
	if err != nil || found {
		return err
	}
	// A backend over an injected keys client alone cannot check the
	// secrets namespace: it refuses the record rather than skip the
	// lookup (go-xkms#3292).
	if err := b.secretsCheckable(); err != nil {
		return err
	}
	_, _, _, err = b.ownedSecret(ctx, attrs)
	return err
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

	// Delete removes the kind of object that holds the key, a key or a
	// secret, after reading the owner from that object (go-xkms#3292).
	if err := b.deleteHolder(ctx, attrs); err != nil {
		return err
	}

	// The key is gone: remove its metadata. A missing entry is not an
	// error here (Delete is idempotent).
	if err := storage.DeleteKey(ctx, b.config.KeyStorage, vaultName(attrs)); err != nil && !errors.Is(err, storage.ErrNotFound) {
		return &errs.Wrapped{Msg: "failed to remove key metadata", Err: err}
	}

	return nil
}

// deleteHolder deletes the object that holds attrs' key: the vault key of
// the name, else the secret GenerateSymmetricKey stored. Either is refused
// unless its own tags name the caller's tenant. Neither existing is not an
// error (Delete is idempotent).
func (b *Backend) deleteHolder(ctx context.Context, attrs *types.KeyAttributes) error {
	name, found, err := b.ownedKey(ctx, attrs)
	if err != nil {
		return err
	}
	if found {
		if _, err := b.client.DeleteKey(ctx, name, nil); err != nil && !isNotFound(err) {
			return &errs.Wrapped{Msg: "failed to delete key", Err: err}
		}
		return nil
	}
	// The secret is deleted under the name it was found and authorized
	// under: an adopted secret keeps its bare name (go-xkms#3292).
	secretName, _, found, err := b.ownedSecret(ctx, attrs)
	if err != nil || !found {
		return err
	}
	deleter, ok := b.secretsClient.(secretDeleter)
	if !ok {
		return &errs.Detail{Err: backend.ErrNotSupported, Detail: "delete: the Key Vault secrets client cannot delete secrets"}
	}
	if _, err := deleter.DeleteSecret(ctx, secretName, nil); err != nil && !isNotFound(err) {
		return &errs.Wrapped{Msg: "failed to delete secret", Err: err}
	}
	return nil
}

// isNotFound reports whether err is Key Vault's HTTP 404.
func isNotFound(err error) bool {
	var respErr *azcore.ResponseError
	return errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound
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
	// so only the reference is dropped. initSecretsClient builds a real client
	// again if this Backend is reused after Close, unless its clients were
	// injected (keysOnly): it then refuses.
	b.secretsClient = nil

	return nil
}

// CreateKey creates a new Azure Key Vault key with the specified attributes.
// Returns the key ID of the created key.
// It only ever creates: a name the vault or the metadata store already holds is
// refused with ErrKeyAlreadyExists, or with ErrKeyNotAdopted when the object of
// the name carries no go-xkms tag.
func (b *Backend) CreateKey(attrs *types.KeyAttributes) (string, error) {
	if attrs == nil {
		return "", &errs.Message{Msg: "attributes cannot be nil"}
	}

	ctx := context.Background()
	if err := b.initClient(ctx); err != nil {
		return "", err
	}

	// Create key parameters based on algorithm
	params, err := b.getKeyParameters(attrs)
	if err != nil {
		return "", err
	}
	// The owner is written on the key in the call that creates it.
	params.Tags = withOwnerTags(params.Tags, attrs.TenantID)

	// Create is create-only, under the name with the owner hash
	// (go-xkms#3292). Key Vault's CreateKey adds a version to an existing
	// key, so the name is reserved in the metadata store, then checked in
	// the vault.
	release, err := b.reserveName(ctx, attrs)
	if err != nil {
		return "", err
	}
	if err := b.nameInVault(ctx, attrs); err != nil {
		release()
		return "", err
	}

	// Create the key
	resp, err := b.client.CreateKey(ctx, vaultName(attrs), params, nil)
	if err != nil {
		release()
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
	bindTenant(metadata, attrs.TenantID)

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return string(keyID), &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if err := storage.SaveKey(ctx, b.config.KeyStorage, vaultName(attrs), metadataBytes); err != nil {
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

	// Only the owner's tenant signs with a key (go-xkms#3322).
	name, version, err := b.checkTenantVersion(ctx, attrs)
	if err != nil {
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
	resp, err := b.client.Sign(ctx, name, version, params, nil)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "Azure Key Vault sign operation failed", Err: err}
	}

	if attrs.KeyAlgorithm == x509.ECDSA {
		return ecdsaResultToDER(resp.Result)
	}
	return resp.Result, nil
}

// ecdsaResultToDER normalizes an Azure Key Vault ECDSA signature to ASN.1 DER.
// Azure returns ES256/384/512 signatures in IEEE-P1363 fixed-width r‖s form, but
// the crypto.Signer contract (and therefore x509, SSH, and every other consumer)
// requires ASN.1 DER. Input that is already DER is returned unchanged, so the
// helper is safe regardless of the client's wire format.
func ecdsaResultToDER(sig []byte) ([]byte, error) {
	var probe struct{ R, S *big.Int }
	if _, err := asn1.Unmarshal(sig, &probe); err == nil {
		return sig, nil // already ASN.1 DER
	}
	if len(sig) == 0 || len(sig)%2 != 0 {
		return nil, &errs.Message{Msg: fmt.Sprintf("azurekv: unexpected ECDSA signature length %d", len(sig))}
	}
	half := len(sig) / 2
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

	// Only the owner's tenant verifies with a key (go-xkms#3292).
	name, version, err := b.checkTenantVersion(ctx, attrs)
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
	resp, err := b.client.Verify(ctx, name, version, params, nil)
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

	// Create is create-only, under the name with the owner hash
	// (go-xkms#3292). Key Vault's CreateKey adds a version to an existing
	// key, so the name is reserved in the metadata store, then checked in
	// the vault.
	release, err := b.reserveName(ctx, attrs)
	if err != nil {
		return "", err
	}
	if err := b.nameInVault(ctx, attrs); err != nil {
		release()
		return "", err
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
		// The owner is written on the key in the call that creates it.
		Tags: withOwnerTags(nil, attrs.TenantID),
	}

	// Create the key
	resp, err := b.client.CreateKey(ctx, vaultName(attrs), params, nil)
	if err != nil {
		release()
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
	bindTenant(metadata, attrs.TenantID)

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return string(keyID), &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if err := storage.SaveKey(ctx, b.config.KeyStorage, vaultName(attrs), metadataBytes); err != nil {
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

	// The key must be in the vault and carry the caller's owner tags
	// (go-xkms#3292). Only an HTTP 404 -- Key Vault's signal that the key
	// genuinely does not exist -- is reported as ErrKeyNotFound. Any other
	// failure (throttling, a transport fault, an RBAC/authorization denial)
	// must not be conflated with "no key yet": getOrGenerateCAKey relies on
	// that distinction to decide whether generating a replacement key is
	// safe.
	if _, err := b.checkTenant(ctx, attrs); err != nil {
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
		metadataBytes, err := b.getRecord(ctx, cn)
		if err != nil {
			continue // Skip a CN whose metadata disappeared between List and Get
		}

		var metadata map[string]interface{}
		if err := json.Unmarshal(metadataBytes, &metadata); err != nil {
			continue // Skip invalid metadata
		}

		// Each listed key carries the tenant its record is bound to, so a
		// tenant-scoped view lists only its own keys; a record whose
		// tenant_id is not a string is skipped like invalid metadata. The
		// record is a cache for listing: every use of the key reads the
		// owner from the vault object (go-xkms#3292). The record's name
		// carries the owner hash; the key's CN is the one the record holds.
		tenant, err := recordTenant(cn, metadata)
		if err != nil {
			continue
		}
		name, ok := listedName(cn, tenant, metadata)
		if !ok {
			continue
		}

		attrs := &types.KeyAttributes{
			CN:       name,
			TenantID: tenant,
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

// The metadata fields that bind a key to its tenant, as pkg/backend/awskms
// writes them (go-xkms#2636): tenant_id names the tenant a key was created
// for (absent: the unscoped caller, the operator), and tenant_bound marks a
// record written after keys were bound to their tenant.
const (
	tenantIDField    = "tenant_id"
	tenantBoundField = "tenant_bound"
)

// bindTenant records in a new key's metadata the tenant it is created for.
func bindTenant(metadata map[string]interface{}, tenant string) {
	metadata[tenantBoundField] = true
	if tenant != "" {
		metadata[tenantIDField] = tenant
	}
}

// recordTenant returns the tenant a metadata record is bound to: its
// tenant_id, or "" when it has none. A non-string tenant_id is refused with
// ErrMetadataStorage.
func recordTenant(cn string, metadata map[string]interface{}) (string, error) {
	v, present := metadata[tenantIDField]
	if !present {
		return "", nil
	}
	owner, ok := v.(string)
	if !ok {
		return "", &errs.Detail{Err: ErrMetadataStorage, Detail: fmt.Sprintf("metadata record for %q has a non-string tenant_id", cn)}
	}
	return owner, nil
}

// listedName returns the CN a metadata record stored under name lists as,
// and false for a record ListKeys skips. A record's fields are trusted for
// listing only when its storage name follows from them: a bound record
// lives under vaultName of its CN and tenant, a record written before
// tenant binding under its bare CN with no tenant, and a name reservation
// is no key yet. So no record a caller wrote under its own name lists as
// another tenant's, or the system's, key (go-xkms#3292).
func listedName(name, tenant string, metadata map[string]interface{}) (string, bool) {
	if reserved, _ := metadata["reserved"].(bool); reserved {
		return "", false
	}
	cn, ok := metadata["cn"].(string)
	if !ok {
		cn = strings.TrimSuffix(name, "-"+ownerHash(tenant))
	}
	if _, bound := metadata[tenantBoundField]; bound {
		return cn, name == vaultName(&types.KeyAttributes{CN: cn, TenantID: tenant})
	}
	_, hasTenant := metadata[tenantIDField]
	return cn, !hasTenant && name == cn
}

// maxVaultObjectName is the longest key or secret name Key Vault accepts.
const maxVaultObjectName = 127

// vaultName is the vault name of the key or secret attrs names: the CN and
// the caller's owner hash, so two tenants never share a name and creating
// one never reaches another tenant's object (go-xkms#3292). The name never
// passes the service's limit (maxVaultObjectName), so the lookup under it
// answers 404 and a legacy object under its bare CN is still found.
func vaultName(attrs *types.KeyAttributes) string {
	suffix := "-" + ownerHash(attrs.TenantID)
	if len(attrs.CN)+len(suffix) <= maxVaultObjectName {
		return attrs.CN + suffix
	}
	// A CN too long to carry the owner suffix within the service's limit
	// keeps a prefix and a hash of the whole CN: the name stays the same
	// for the same CN and tenant and distinct for different CNs. The record
	// holds the CN itself, so nothing maps the name back (go-xkms#3292).
	sum := sha256.Sum256([]byte(attrs.CN))
	tag := hex.EncodeToString(sum[:8])
	keep := maxVaultObjectName - len(suffix) - len(tag) - 1
	return attrs.CN[:keep] + "-" + tag + suffix
}

// findKey looks up the key attrs names: the name with the caller's owner
// hash, else a key AdoptKey tagged under its own name. found is false when
// neither exists.
func (b *Backend) findKey(ctx context.Context, attrs *types.KeyAttributes) (string, azkeys.GetKeyResponse, bool, error) {
	for _, name := range []string{vaultName(attrs), attrs.CN} {
		resp, err := b.client.GetKey(ctx, name, "", nil)
		found, err := vaultKeyFound(name, resp, err)
		if err != nil || found {
			return name, resp, found, err
		}
	}
	return "", azkeys.GetKeyResponse{}, false, nil
}

// ownedKey returns the vault name of the key attrs names after reading its
// owner from the key's own tags: another tenant's key, or one without our
// tags, is refused with ErrKeyTenantMismatch. The metadata record never
// decides. found is false when no key of the name exists.
func (b *Backend) ownedKey(ctx context.Context, attrs *types.KeyAttributes) (string, bool, error) {
	name, resp, found, err := b.findKey(ctx, attrs)
	if err != nil || !found {
		return name, found, err
	}
	return name, true, checkOwnerTags("key", name, resp.Tags, attrs)
}

// checkKeyFree refuses a key name already in the vault, whoever owns it:
// creating a key is create-only (go-xkms#3292). A key of the name without
// any go-xkms tag is ErrKeyNotAdopted, so the caller learns it must be
// adopted, not replaced.
func (b *Backend) checkKeyFree(ctx context.Context, attrs *types.KeyAttributes) error {
	name, resp, found, err := b.findKey(ctx, attrs)
	if err != nil {
		return err
	}
	if found {
		return existsError("key", name, resp.Tags, attrs)
	}
	return nil
}

// existsError is the error for a create that finds an object of the name:
// ErrKeyNotAdopted when it carries no go-xkms tag, else ErrKeyAlreadyExists.
func existsError(kind, name string, tags map[string]*string, attrs *types.KeyAttributes) error {
	if tags[managedTag] == nil && tags[ownerTag] == nil {
		return notAdopted(kind, name)
	}
	return &errs.Detail{Err: ErrKeyAlreadyExists, Detail: attrs.CN}
}

// reserveName takes the logical name of attrs in the metadata store before
// any create or import reaches the vault: a guarded create-if-absent of the
// record at vaultName(attrs), the one record a key and a secret of the name
// share (go-xkms#3292). A name already reserved or recorded is
// ErrKeyAlreadyExists and the caller makes no cloud call, so two concurrent
// creates of one name never both reach Key Vault, whose CreateKey and
// SetSecret add a version to an existing object. The caller calls release
// when its cloud call fails; on success it overwrites the reservation with
// the object's record.
func (b *Backend) reserveName(ctx context.Context, attrs *types.KeyAttributes) (release func(), err error) {
	record := map[string]interface{}{"cn": attrs.CN, "reserved": true}
	bindTenant(record, attrs.TenantID)
	data, err := json.Marshal(record)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to marshal name reservation", Err: err}
	}
	name := vaultName(attrs)
	stored, err := storage.SaveKeyIfAbsent(ctx, b.config.KeyStorage, name, data)
	if err != nil {
		return nil, &errs.Joined{Lead: ErrMetadataStorage, Detail: fmt.Sprintf("failed to reserve name %q", attrs.CN), Cause: err}
	}
	if !stored {
		return nil, &errs.Detail{Err: ErrKeyAlreadyExists, Detail: attrs.CN}
	}
	return func() {
		_ = storage.DeleteKey(context.WithoutCancel(ctx), b.config.KeyStorage, name)
	}, nil
}

// checkTenant returns the vault name of the caller's key after checking its
// owner tags (ownedKey); a missing key is ErrKeyNotFound. Every use of a key
// calls it before it touches the key or its record.
func (b *Backend) checkTenant(ctx context.Context, attrs *types.KeyAttributes) (string, error) {
	name, _, err := b.checkTenantVersion(ctx, attrs)
	return name, err
}

// checkTenantVersion is checkTenant that also returns the version whose
// owner tags it checked. Key Vault tags belong to a version, so an
// operation that uses the key passes this version to Key Vault: a rotation
// between the check and the use never lets it use a version whose owner it
// did not check (go-xkms#3292).
func (b *Backend) checkTenantVersion(ctx context.Context, attrs *types.KeyAttributes) (name, version string, err error) {
	name, resp, found, err := b.findKey(ctx, attrs)
	if err != nil {
		return "", "", err
	}
	if !found {
		return "", "", &errs.Detail{Err: backend.ErrKeyNotFound, Detail: attrs.CN}
	}
	if err := checkOwnerTags("key", name, resp.Tags, attrs); err != nil {
		return "", "", err
	}
	if resp.Key == nil || resp.Key.KID == nil {
		return "", "", &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("key %q has no version", name)}
	}
	version, err = parseKeyVersion(*resp.Key.KID)
	if err != nil {
		return "", "", err
	}
	return name, version, nil
}

// vaultKeyFound reports, from the answer to a GetKey of name, whether the
// vault holds that key. Only an HTTP 404 means it does not: any other
// failure (throttling, a 403, the network) is ErrKeyRetrievalFailed, so an
// unrecorded name is never judged free and bound to the caller
// (go-xkms#3292). An answer without a key or a key identifier is
// ErrKeyRetrievalFailed too.
func vaultKeyFound(name string, resp azkeys.GetKeyResponse, err error) (bool, error) {
	if err != nil {
		var respErr *azcore.ResponseError
		if errors.As(err, &respErr) && respErr.StatusCode == http.StatusNotFound {
			return false, nil
		}
		return false, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to look up key %q", name), Cause: err}
	}
	if resp.Key == nil || resp.Key.KID == nil {
		// An answer that names no key is not an answer that the key is
		// absent: only an HTTP 404 is (go-xkms#3292).
		return false, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("lookup of key %q returned no key identifier", name)}
	}
	return true, nil
}

// The tags every Key Vault key and secret this backend creates carries, set
// in the call that creates it (go-xkms#3292): ownerTag names the owning
// tenant by ownerHash, and managedTag says the object is go-xkms's. Every
// use reads them from the object it is about to use; an object without them
// is refused for every caller.
const (
	ownerTag        = "xkms-owner"
	managedTag      = "xkms-managed"
	managedTagValue = "go-xkms"
)

// ownerHash returns the fixed-length lower-case owner value of tenant ("" is
// the system tenant): 32 hex digits of a SHA-256 of the tenant ID.
func ownerHash(tenant string) string {
	sum := sha256.Sum256([]byte("go-xkms-tenant\x00" + tenant))
	return hex.EncodeToString(sum[:16])
}

// withOwnerTags returns tags with the owner and managed tags of tenant added.
func withOwnerTags(tags map[string]*string, tenant string) map[string]*string {
	out := make(map[string]*string, len(tags)+2)
	maps.Copy(out, tags)
	owner, managed := ownerHash(tenant), managedTagValue
	out[ownerTag] = &owner
	out[managedTag] = &managed
	return out
}

// notAdopted is the error for an object of the name that exists without a
// go-xkms owner: ErrKeyNotAdopted, which also satisfies
// errors.Is(err, ErrKeyTenantMismatch) and never ErrKeyNotFound.
func notAdopted(kind, name string) error {
	return &errs.Joined{Lead: ErrKeyNotAdopted, Detail: fmt.Sprintf("%s %q carries no go-xkms owner tag", kind, name), Cause: ErrKeyTenantMismatch}
}

// checkOwnerTags refuses with ErrKeyTenantMismatch a caller whose tenant
// the tags of the named object do not name as owner, and with
// ErrKeyNotAdopted every caller when the object carries no go-xkms tags.
func checkOwnerTags(kind, name string, tags map[string]*string, attrs *types.KeyAttributes) error {
	managed, owner := tags[managedTag], tags[ownerTag]
	if managed == nil && owner == nil {
		return notAdopted(kind, name)
	}
	if managed == nil || *managed != managedTagValue || owner == nil || *owner != ownerHash(attrs.TenantID) {
		return &errs.Detail{Err: ErrKeyTenantMismatch, Detail: fmt.Sprintf("%s %q", kind, name)}
	}
	return nil
}

// azurekvSigner implements crypto.Signer using Azure Key Vault. It pins the
// key version resolved when the Signer was constructed, so Public() always
// matches the exact version Sign() uses even if the key is rotated later.
type azurekvSigner struct {
	// name is the key's name in the vault (vaultName, or an adopted key's).
	name      string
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
	// name is the key's name in the vault (vaultName, or an adopted key's).
	name      string
	backend   *Backend
	attrs     *types.KeyAttributes
	publicKey crypto.PublicKey
	version   string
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

// publicKeyMatches reports whether got is the expected public key. A nil
// expected matches: the caller holds no public key to compare (go-xkms#3292).
func publicKeyMatches(got, expected crypto.PublicKey) bool {
	if expected == nil {
		return true
	}
	eq, ok := expected.(interface{ Equal(crypto.PublicKey) bool })
	return ok && eq.Equal(got)
}

// Signer returns a crypto.Signer for the key identified by attrs.
func (b *Backend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	if attrs == nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "attributes cannot be nil"}
	}

	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	// Only the owner's tenant signs with a key (go-xkms#3322). The
	// returned object is pinned to the version whose owner tags were
	// checked, so Public() and every later call use that exact version even
	// if the key is rotated later (go-xkms#3292).
	name, version, err := b.checkTenantVersion(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Get the public key for that exact version
	pubKeyBytes, err := b.client.GetPublicKey(ctx, name, version)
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
		name:      name,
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

	// Only the owner's tenant decrypts with a key (go-xkms#3322). The
	// returned object is pinned to the version whose owner tags were
	// checked, so Public() and every later call use that exact version even
	// if the key is rotated later (go-xkms#3292).
	name, version, err := b.checkTenantVersion(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Get the public key for that exact version
	pubKeyBytes, err := b.client.GetPublicKey(ctx, name, version)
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
		name:      name,
		publicKey: publicKey,
		version:   version,
	}, nil
}

// RotateKey rotates/updates a key identified by attrs.
// For Azure Key Vault, this uses the RotateKey API to create a new key version,
// for an oct (symmetric) key as for an asymmetric one, and never deletes the
// key being rotated. A symmetric key held in a secret is refused with
// ErrUnsupportedOperation (refuseSecretRotation).
func (b *Backend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return &errs.Message{Msg: "attributes cannot be nil"}
	}

	if err := b.initClient(ctx); err != nil {
		return err
	}

	// A rotation of this caller's whose tags were not written is finished
	// first, for every kind of key: its new version carries no owner, so
	// the owner checks below would refuse it (go-xkms#3292).
	if done, err := b.finishRotation(ctx, attrs); done || err != nil {
		return err
	}

	// A symmetric key is held by an oct key in the Keys API (made by
	// CreateSecretKey or adopted) or by a secret (made by
	// GenerateSymmetricKey). The owned holder is resolved first: an oct
	// key rotates through the Keys API below, as an asymmetric key does.
	// A secret-held key is not rotated: Unseal reads the latest secret
	// version, so data sealed under the old version could not be opened
	// (go-xkms#3292).
	if attrs.IsSymmetric() {
		_, found, err := b.ownedKey(ctx, attrs)
		if err != nil {
			return err
		}
		if !found {
			return b.refuseSecretRotation(ctx, attrs)
		}
	}

	// Only the owner's tenant rotates a key (go-xkms#3322).
	name, err := b.checkTenant(ctx, attrs)
	if err != nil {
		return err
	}

	// A new version may need the owner tags written on it: a client that
	// cannot write them is refused before the key is rotated.
	updater, err := b.keyTagUpdater("rotate")
	if err != nil {
		return err
	}

	// Rotate the key using Azure Key Vault's RotateKey API. Key Vault tags
	// belong to a key version; the Rotate Key operation
	// (https://learn.microsoft.com/rest/api/keyvault/keys/rotate-key/rotate-key)
	// returns the new version with its tags. When the new version does not
	// carry the owner tags, they are written on it at once, before any use
	// reads them (go-xkms#3292).
	resp, err := b.client.RotateKey(ctx, name, nil)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to rotate key", Err: err}
	}
	if checkOwnerTags("key", name, resp.Tags, attrs) == nil {
		return nil
	}
	if resp.Key == nil || resp.Key.KID == nil {
		return &errs.Message{Msg: "invalid response from Azure Key Vault"}
	}
	version, err := parseKeyVersion(*resp.Key.KID)
	if err != nil {
		return err
	}
	if _, err := updater.UpdateKey(ctx, name, version, azkeys.UpdateKeyParameters{Tags: withOwnerTags(resp.Tags, attrs.TenantID)}, nil); err != nil {
		// The new version is the owner's, made by this call after the
		// owner check: a retry by the owner tags this exact version, and
		// after a restart AdoptKey does (finishUntaggedVersion).
		b.untagged.Store(rotationKey(attrs), pendingRotation{name: name, version: version})
		return &errs.Wrapped{Msg: "failed to tag the rotated key", Err: err}
	}

	return nil
}

// pendingRotation is a key version this process made by RotateKey, for an
// owner it had checked, whose owner tags it failed to write.
type pendingRotation struct {
	name, version string
}

// rotationKey identifies a caller's key across tenants.
func rotationKey(attrs *types.KeyAttributes) string {
	return attrs.TenantID + "\x00" + attrs.CN
}

// finishRotation writes the owner tags on a version an earlier RotateKey by
// the same tenant made and failed to tag, when that version is still the
// latest and still carries no tag of ours. done is true when it did, which
// completes the rotation. Any other state leaves the pending entry for the
// owner check to decide.
func (b *Backend) finishRotation(ctx context.Context, attrs *types.KeyAttributes) (done bool, err error) {
	v, ok := b.untagged.Load(rotationKey(attrs))
	if !ok {
		return false, nil
	}
	pending := v.(pendingRotation)
	resp, err := b.client.GetKey(ctx, pending.name, "", nil)
	if found, err := vaultKeyFound(pending.name, resp, err); err != nil || !found {
		return false, err
	}
	latest, err := parseKeyVersion(*resp.Key.KID)
	if err != nil || latest != pending.version || resp.Tags[managedTag] != nil || resp.Tags[ownerTag] != nil {
		b.untagged.Delete(rotationKey(attrs))
		return false, nil
	}
	updater, err := b.keyTagUpdater("rotate")
	if err != nil {
		return false, err
	}
	if _, err := updater.UpdateKey(ctx, pending.name, pending.version, azkeys.UpdateKeyParameters{Tags: withOwnerTags(resp.Tags, attrs.TenantID)}, nil); err != nil {
		return false, &errs.Wrapped{Msg: "failed to tag the rotated key", Err: err}
	}
	b.untagged.Delete(rotationKey(attrs))
	return true, nil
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
	resp, err := s.backend.client.Sign(ctx, s.name, s.version, params, nil)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "Azure Key Vault sign operation failed", Err: err}
	}

	// Azure returns ECDSA signatures as IEEE-P1363 r‖s; crypto.Signer requires
	// ASN.1 DER. Normalize so the key works as an x509/SSH signer.
	if _, ok := s.publicKey.(*ecdsa.PublicKey); ok {
		return ecdsaResultToDER(resp.Result)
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
	resp, err := d.backend.client.Decrypt(ctx, d.name, d.version, params, nil)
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

// AdoptKey brings a Key Vault key made outside go-xkms under it, for a key
// under external custody. It is the system administrator's call: the caller
// names the tenant the key is for in attrs.TenantID. It finds the key by its
// name (attrs.CN), checks that it is enabled and of the expected type, size
// or curve, writes the owner tags on the key (UpdateKey) and the record
// CreateKey would have written. It never creates a key: with no key under the
// name it returns backend.ErrKeyNotFound, a key of another algorithm, size or
// curve is refused with ErrAdoptedKeyMismatch, and a key that already
// carries a tag of ours with ErrKeyTenantMismatch (go-xkms#3292).
// Symmetric attributes adopt a secret, else an oct key, of the bare name
// (adoptSymmetric). Every kind keeps its name and its material; the record
// names the vault name it is under. A non-nil expected public key is compared
// with the public key of the version adopted before the tag write: a
// mismatch is ErrAdoptedKeyMismatch and nothing is written. A symmetric key
// has no public key: a non-nil expected is refused for it with
// backend.ErrNotSupported.
// AdoptKey also finishes a rotation whose new version got no owner tags, for
// the tenant that owns the version before it (finishUntaggedVersion).
func (b *Backend) AdoptKey(ctx context.Context, attrs *types.KeyAttributes, expected crypto.PublicKey) error {
	if attrs == nil {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "attributes cannot be nil"}
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	if err := b.initClient(ctx); err != nil {
		return err
	}
	if attrs.IsSymmetric() {
		if expected != nil {
			return &errs.Detail{Err: backend.ErrNotSupported, Detail: fmt.Sprintf("adopt: symmetric key %q has no public key to compare with the expected one", attrs.CN)}
		}
		return b.adoptSymmetric(ctx, attrs)
	}

	params, err := b.getKeyParameters(attrs)
	if err != nil {
		return err
	}
	updater, err := b.keyTagUpdater("adopt")
	if err != nil {
		return err
	}

	// The tenant already has a key of this CN under its owner-hash name:
	// only an interrupted rotation of it is left to finish.
	if found, err := b.adoptOwnName(ctx, attrs, expected); found || err != nil {
		return err
	}
	// A key and a secret share one name and one metadata record, as on
	// create and on symmetric adoption: a secret under either name refuses
	// the adoption before any tag is written. A backend over a keys client
	// alone cannot check that and refuses (go-xkms#3292).
	if err := b.secretsCheckable(); err != nil {
		return err
	}
	if name, _, found, err := b.findSecret(ctx, attrs); err != nil {
		return err
	} else if found {
		return &errs.Detail{Err: ErrKeyAlreadyExists, Detail: fmt.Sprintf("a secret %q holds the name of key %q", name, attrs.CN)}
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
	// A key that already carries a tag of ours is go-xkms's, a tenant's or
	// the system's: adopting it again would move it (go-xkms#3292).
	// An adoption of this tenant's stopped after its tag write is finished.
	finish := false
	if resp.Tags[managedTag] != nil || resp.Tags[ownerTag] != nil {
		unfinished, err := b.adoptionUnfinished(ctx, attrs, "key", resp.Tags)
		if err != nil {
			return err
		}
		if !unfinished {
			return &errs.Detail{Err: ErrKeyTenantMismatch, Detail: fmt.Sprintf("key %q is already owned", attrs.CN)}
		}
		finish = true
	}
	if resp.Attributes != nil && resp.Attributes.Enabled != nil && !*resp.Attributes.Enabled {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s is disabled", attrs.CN)}
	}

	// The owner is written on the key itself, on its current version:
	// every use reads it from there (go-xkms#3292). That version's public
	// key is the one checked.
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
	if !publicKeyMatches(publicKey, expected) {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("key %s does not hold the expected public key", attrs.CN)}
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

	if !finish {
		if _, err := updater.UpdateKey(ctx, attrs.CN, version, azkeys.UpdateKeyParameters{Tags: withOwnerTags(resp.Tags, attrs.TenantID)}, nil); err != nil {
			return &errs.Wrapped{Msg: "failed to tag the adopted key", Err: err}
		}
	}

	// The key keeps its own name; the record says which name it is under.
	metadata := map[string]interface{}{
		"key_id":       *resp.Key.KID,
		"key_type":     attrs.KeyType.String(),
		"cn":           attrs.CN,
		"algorithm":    attrs.KeyAlgorithm.String(),
		cloudNameField: attrs.CN,
	}
	return b.saveAdoptedRecord(ctx, attrs, metadata)
}
