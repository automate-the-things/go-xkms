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

//go:build gcpkms

package gcpkms

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"hash/crc32"
	"io"
	"maps"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/internal/kmsprovenance"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	kms "cloud.google.com/go/kms/apiv1"
	"cloud.google.com/go/kms/apiv1/kmspb"
	"github.com/jeremyhahn/go-xkms/internal/backenderr"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"google.golang.org/api/iterator"
	"google.golang.org/api/option"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/fieldmaskpb"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// KMSClient defines the interface for GCP KMS operations.
// This interface allows for mocking in tests. It lists exactly the
// operations Backend calls; GetImportJob was removed (go-xkms#705) because
// no Backend method ever called it -- an unused interface method can only
// be covered by a test that calls it directly with no Backend behavior to
// assert, which is coverage padding, not a real test.
type KMSClient interface {
	CreateCryptoKey(ctx context.Context, req *kmspb.CreateCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error)
	GetCryptoKey(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error)
	GetCryptoKeyVersion(ctx context.Context, req *kmspb.GetCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error)
	ListCryptoKeys(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error)
	ListCryptoKeyVersions(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error)
	AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...interface{}) (*kmspb.AsymmetricSignResponse, error)
	AsymmetricDecrypt(ctx context.Context, req *kmspb.AsymmetricDecryptRequest, opts ...interface{}) (*kmspb.AsymmetricDecryptResponse, error)
	GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error)
	CreateCryptoKeyVersion(ctx context.Context, req *kmspb.CreateCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error)
	UpdateCryptoKeyPrimaryVersion(ctx context.Context, req *kmspb.UpdateCryptoKeyPrimaryVersionRequest, opts ...interface{}) (*kmspb.CryptoKey, error)
	DestroyCryptoKeyVersion(ctx context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error)
	Encrypt(ctx context.Context, req *kmspb.EncryptRequest, opts ...interface{}) (*kmspb.EncryptResponse, error)
	Decrypt(ctx context.Context, req *kmspb.DecryptRequest, opts ...interface{}) (*kmspb.DecryptResponse, error)
	CreateImportJob(ctx context.Context, req *kmspb.CreateImportJobRequest, opts ...interface{}) (*kmspb.ImportJob, error)
	ImportCryptoKeyVersion(ctx context.Context, req *kmspb.ImportCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error)
	Close() error
}

// cryptoKeyUpdater is the optional part of a KMSClient that updates a
// CryptoKey. AdoptKey writes the owner labels with it; a client without it
// is refused adoption with backend.ErrNotSupported before anything changes,
// and keeps every other operation.
type cryptoKeyUpdater interface {
	UpdateCryptoKey(ctx context.Context, req *kmspb.UpdateCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error)
}

// The Cloud KMS client go-xkms builds always updates CryptoKeys.
var _ cryptoKeyUpdater = (*realKMSClient)(nil)

// realKMSClient wraps the actual GCP KMS client to implement our interface.
type realKMSClient struct {
	*kms.KeyManagementClient
}

func (r *realKMSClient) CreateCryptoKey(ctx context.Context, req *kmspb.CreateCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
	return r.KeyManagementClient.CreateCryptoKey(ctx, req)
}

func (r *realKMSClient) GetCryptoKey(ctx context.Context, req *kmspb.GetCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
	return r.KeyManagementClient.GetCryptoKey(ctx, req)
}

func (r *realKMSClient) UpdateCryptoKey(ctx context.Context, req *kmspb.UpdateCryptoKeyRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
	return r.KeyManagementClient.UpdateCryptoKey(ctx, req)
}

func (r *realKMSClient) GetCryptoKeyVersion(ctx context.Context, req *kmspb.GetCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
	return r.KeyManagementClient.GetCryptoKeyVersion(ctx, req)
}

func (r *realKMSClient) AsymmetricSign(ctx context.Context, req *kmspb.AsymmetricSignRequest, opts ...interface{}) (*kmspb.AsymmetricSignResponse, error) {
	return r.KeyManagementClient.AsymmetricSign(ctx, req)
}

func (r *realKMSClient) GetPublicKey(ctx context.Context, req *kmspb.GetPublicKeyRequest, opts ...interface{}) (*kmspb.PublicKey, error) {
	return r.KeyManagementClient.GetPublicKey(ctx, req)
}

func (r *realKMSClient) DestroyCryptoKeyVersion(ctx context.Context, req *kmspb.DestroyCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
	return r.KeyManagementClient.DestroyCryptoKeyVersion(ctx, req)
}

func (r *realKMSClient) ListCryptoKeys(ctx context.Context, req *kmspb.ListCryptoKeysRequest, opts ...interface{}) ([]*kmspb.CryptoKey, error) {
	it := r.KeyManagementClient.ListCryptoKeys(ctx, req)
	var keys []*kmspb.CryptoKey
	for {
		key, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, err
		}
		keys = append(keys, key)
	}
	return keys, nil
}

func (r *realKMSClient) ListCryptoKeyVersions(ctx context.Context, req *kmspb.ListCryptoKeyVersionsRequest, opts ...interface{}) ([]*kmspb.CryptoKeyVersion, error) {
	it := r.KeyManagementClient.ListCryptoKeyVersions(ctx, req)
	var versions []*kmspb.CryptoKeyVersion
	for {
		version, err := it.Next()
		if err == iterator.Done {
			break
		}
		if err != nil {
			return nil, err
		}
		versions = append(versions, version)
	}
	return versions, nil
}

func (r *realKMSClient) AsymmetricDecrypt(ctx context.Context, req *kmspb.AsymmetricDecryptRequest, opts ...interface{}) (*kmspb.AsymmetricDecryptResponse, error) {
	return r.KeyManagementClient.AsymmetricDecrypt(ctx, req)
}

func (r *realKMSClient) CreateCryptoKeyVersion(ctx context.Context, req *kmspb.CreateCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
	return r.KeyManagementClient.CreateCryptoKeyVersion(ctx, req)
}

func (r *realKMSClient) UpdateCryptoKeyPrimaryVersion(ctx context.Context, req *kmspb.UpdateCryptoKeyPrimaryVersionRequest, opts ...interface{}) (*kmspb.CryptoKey, error) {
	return r.KeyManagementClient.UpdateCryptoKeyPrimaryVersion(ctx, req)
}

func (r *realKMSClient) Encrypt(ctx context.Context, req *kmspb.EncryptRequest, opts ...interface{}) (*kmspb.EncryptResponse, error) {
	return r.KeyManagementClient.Encrypt(ctx, req)
}

func (r *realKMSClient) Decrypt(ctx context.Context, req *kmspb.DecryptRequest, opts ...interface{}) (*kmspb.DecryptResponse, error) {
	return r.KeyManagementClient.Decrypt(ctx, req)
}

func (r *realKMSClient) CreateImportJob(ctx context.Context, req *kmspb.CreateImportJobRequest, opts ...interface{}) (*kmspb.ImportJob, error) {
	return r.KeyManagementClient.CreateImportJob(ctx, req)
}

func (r *realKMSClient) ImportCryptoKeyVersion(ctx context.Context, req *kmspb.ImportCryptoKeyVersionRequest, opts ...interface{}) (*kmspb.CryptoKeyVersion, error) {
	return r.KeyManagementClient.ImportCryptoKeyVersion(ctx, req)
}

// Backend implements the types.KeyProvider interface using Google Cloud KMS.
type Backend struct {
	config  *Config
	client  KMSClient
	tracker types.AEADSafetyTracker // AEAD safety tracker for nonce/bytes tracking
	mu      sync.RWMutex

	// versionCache maps a key's CN to the full resource name of its current
	// primary crypto key version. It is populated lazily by
	// resolvePrimaryVersionName and kept current by RotateKey and by key
	// creation, so sign/decrypt/public-key operations track rotations
	// instead of remaining pinned to the version created at generation
	// time. Signers and Decrypters capture the resolved name at
	// construction and never consult this cache again, so they stay
	// pinned to the version whose public key they reported.
	versionCache sync.Map

	types.KeyProvider
}

// NewBackend creates a new GCP KMS backend with the provided configuration.
// It initializes the KMS client and validates the configuration.
func NewBackend(ctx context.Context, config *Config) (*Backend, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}

	// Build client options
	var opts []option.ClientOption

	// Add credentials if provided
	if len(config.CredentialsJSON) > 0 {
		opts = append(opts, option.WithCredentialsJSON(config.CredentialsJSON)) //nolint:staticcheck // SA1019: Config.CredentialsJSON is a supported knob of this backend's own API; switching the underlying client-auth mechanism is a separate, behavior-sensitive change
	} else if config.CredentialsFile != "" {
		opts = append(opts, option.WithCredentialsFile(config.CredentialsFile)) //nolint:staticcheck // SA1019: Config.CredentialsFile is a supported knob of this backend's own API; see CredentialsJSON above
	}

	// Add custom endpoint if provided (for testing with emulator)
	if config.Endpoint != "" {
		opts = append(opts, option.WithEndpoint(config.Endpoint))
	}

	// Plaintext gRPC without authentication, for local emulators only.
	// Validate() rejects Insecure without a custom Endpoint.
	if config.Insecure {
		opts = append(opts,
			option.WithoutAuthentication(),
			option.WithGRPCDialOption(grpc.WithTransportCredentials(insecure.NewCredentials()))) // insecure-ok: explicit Config.Insecure, gated to a custom Endpoint (local emulator only) by Validate(). Allowlisted in Makefile check-insecure-tls.
	}

	// Create KMS client
	kmsClient, err := kms.NewKeyManagementClient(ctx, opts...)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create KMS client", Err: err}
	}

	// Create default tracker if none provided
	tracker := config.Tracker
	if tracker == nil {
		tracker = backend.NewMemoryAEADTracker()
	}

	return &Backend{
		config:  config,
		client:  &realKMSClient{KeyManagementClient: kmsClient},
		tracker: tracker,
	}, nil
}

// NewBackendWithClient creates a new GCP KMS backend with a custom KMS client.
// This is primarily used for testing with mock clients.
func NewBackendWithClient(config *Config, client KMSClient) (*Backend, error) {
	if err := config.Validate(); err != nil {
		return nil, err
	}

	// Create default tracker if none provided
	tracker := config.Tracker
	if tracker == nil {
		tracker = backend.NewMemoryAEADTracker()
	}

	return &Backend{
		config:  config,
		client:  client,
		tracker: tracker,
	}, nil
}

// Type returns the backend type identifier.
func (b *Backend) Type() types.BackendType {
	return backend.BackendTypeGCPKMS
}

// Capabilities returns the capabilities of this backend.
// GCP KMS is a cloud-based HSM service with hardware-backed security.
// SecurityLevel is Medium - keys are protected by cloud HSMs but network-dependent.
func (b *Backend) Capabilities() types.Capabilities {
	return types.Capabilities{
		Keys:                true,
		HardwareBacked:      true, // GCP KMS uses FIPS 140-2 Level 3 validated HSMs
		Signing:             true,
		Decryption:          true,
		KeyRotation:         true,
		SymmetricEncryption: true,  // GCP KMS supports symmetric encryption
		Import:              true,  // GCP KMS supports key import via wrapping
		Export:              false, // GCP KMS does not allow key extraction
		SecurityLevel:       types.SecurityLevelMedium,
		// The RSA_SIGN_PKCS1 and EC_SIGN algorithms the backend creates, and
		// GOOGLE_SYMMETRIC_ENCRYPTION (AES-256-GCM).
		KeyAlgorithms: types.KeyAlgorithms{
			RSAKeySizes: []int{types.RSAKeySize2048, types.RSAKeySize3072, types.RSAKeySize4096},
			ECDSACurves: []string{"P-256", "P-384"},
			Symmetric:   []types.SymmetricAlgorithm{types.SymmetricAES256GCM},
		},
	}
}

// Get retrieves the public key for a KMS key.
// For GCP KMS, this fetches the public key from the key version.
func (b *Backend) Get(attrs *types.KeyAttributes, extension types.FSExtension) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.client == nil {
		return nil, ErrNotInitialized
	}

	ctx := context.Background()
	// Another tenant's public key is refused (go-xkms#3322).
	if err := b.checkTenant(ctx, attrs); err != nil {
		return nil, err
	}
	keyName, err := b.resolvePrimaryVersionName(ctx, attrs.CN)
	if err != nil {
		return nil, err
	}

	req := &kmspb.GetPublicKeyRequest{
		Name: keyName,
	}

	// Only a gRPC NotFound status -- Cloud KMS's signal that the key version
	// genuinely does not exist -- is reported as ErrKeyNotFound. Any other
	// failure (throttling, a transport fault, an IAM/authorization denial)
	// must not be conflated with "no key yet" (matches GetKey's
	// classification).
	pubKey, err := b.client.GetPublicKey(ctx, req)
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("%s: %v", attrs.CN, err)}
		}
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("%s: %v", attrs.CN, err)}
	}

	// Return PEM-encoded public key
	return []byte(pubKey.Pem), nil
}

// Save is not supported for GCP KMS as keys are managed by GCP.
// Use GenerateKey methods to create keys in KMS.
func (b *Backend) Save(attrs *types.KeyAttributes, data []byte, extension types.FSExtension, overwrite bool) error {
	return &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: "cannot save data to GCP KMS, use GenerateKey methods"}
}

// Delete destroys the key's resolved version and every other ENABLED or
// DISABLED version in GCP KMS, so no later call resolves the logical key.
// Note: GCP KMS uses soft deletion and keys can be restored within a retention period.
func (b *Backend) Delete(attrs *types.KeyAttributes) error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.client == nil {
		return ErrNotInitialized
	}

	ctx := context.Background()
	// Only the owner's tenant deletes a key (go-xkms#3322).
	if err := b.checkTenant(ctx, attrs); err != nil {
		return err
	}
	return b.destroyKey(ctx, attrs)
}

// destroyKey destroys every version of the key. The caller holds b.mu and
// has checked the caller's tenant.
func (b *Backend) destroyKey(ctx context.Context, attrs *types.KeyAttributes) error {
	keyName, err := b.resolvePrimaryVersionName(ctx, attrs.CN)
	if err != nil {
		if errors.Is(err, ErrNoUsableVersion) {
			return b.destroyedKeyError(ctx, attrs.CN, err)
		}
		return err
	}

	// The destroyed versions must not serve later calls: a retry resolves
	// the key's versions afresh.
	defer b.versionCache.Delete(attrs.CN)

	req := &kmspb.DestroyCryptoKeyVersionRequest{
		Name: keyName,
	}

	_, err = b.client.DestroyCryptoKeyVersion(ctx, req)
	if err != nil {
		return &errs.Wrapped{Msg: fmt.Sprintf("failed to destroy key %s", attrs.CN), Err: err}
	}

	return b.destroyRemainingVersions(ctx, attrs.CN, keyName)
}

// destroyRemainingVersions destroys every version of keyID other than
// destroyed that could still serve, or be re-enabled to serve, the logical
// key. A rotated key keeps its older versions ENABLED, and resolution picks
// the newest ENABLED one: leaving them would let Sign and Signer resume on
// an older version after a successful delete.
func (b *Backend) destroyRemainingVersions(ctx context.Context, keyID, destroyed string) error {
	versions, err := b.client.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{
		Parent: b.cryptoKeyName(keyID),
	})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return nil
		}
		return &errs.Wrapped{Msg: fmt.Sprintf("failed to list versions of key %s", keyID), Err: err}
	}
	for _, version := range versions {
		if version.Name == destroyed {
			continue
		}
		switch version.State {
		case kmspb.CryptoKeyVersion_ENABLED, kmspb.CryptoKeyVersion_DISABLED:
		default:
			continue
		}
		if _, err := b.client.DestroyCryptoKeyVersion(ctx, &kmspb.DestroyCryptoKeyVersionRequest{
			Name: version.Name,
		}); err != nil {
			return &errs.Wrapped{Msg: fmt.Sprintf("failed to destroy version %s of key %s", version.Name, keyID), Err: err}
		}
	}
	return nil
}

// destroyedKeyError classifies a crypto key that has no enabled version.
// Cloud KMS retains the CryptoKey resource after its versions are
// destroyed, so a repeated delete finds the name but no version to destroy.
// Only when every listed version is confirmed destroyed or scheduled for
// destruction is backenderr.ErrKeyDestroyed returned; a key holding a disabled
// (restorable) version, or a failed listing, keeps the original error.
func (b *Backend) destroyedKeyError(ctx context.Context, keyID string, cause error) error {
	versions, err := b.client.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{
		Parent: b.cryptoKeyName(keyID),
	})
	if err != nil {
		return cause
	}
	for _, version := range versions {
		switch version.State {
		case kmspb.CryptoKeyVersion_DESTROYED, kmspb.CryptoKeyVersion_DESTROY_SCHEDULED:
		default:
			return cause
		}
	}
	return &errs.Detail{Err: backenderr.ErrKeyDestroyed, Detail: keyID}
}

// Close releases resources held by the backend.
func (b *Backend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.client == nil {
		return nil
	}

	return b.client.Close()
}

// waitForKeyEnabled polls the key version status until it becomes ENABLED.
// GCP KMS keys go through a PENDING_GENERATION state after creation.
// This function waits for the key to be ready for use with a configurable timeout.
func (b *Backend) waitForKeyEnabled(ctx context.Context, keyVersionName string, timeout time.Duration) error {
	deadline := time.Now().Add(timeout)
	pollInterval := 500 * time.Millisecond

	for time.Now().Before(deadline) {
		req := &kmspb.GetCryptoKeyVersionRequest{
			Name: keyVersionName,
		}

		version, err := b.client.GetCryptoKeyVersion(ctx, req)
		if err != nil {
			return &errs.Wrapped{Msg: "failed to get key version status", Err: err}
		}

		if version.State == kmspb.CryptoKeyVersion_ENABLED {
			return nil
		}

		if version.State != kmspb.CryptoKeyVersion_PENDING_GENERATION {
			return &errs.Message{Msg: fmt.Sprintf("key version in unexpected state: %s", version.State.String())}
		}

		time.Sleep(pollInterval)
	}

	return &errs.Message{Msg: fmt.Sprintf("timeout waiting for key to be enabled after %v", timeout)}
}

// GenerateKey generates a new private key with the given attributes.
// For GCP KMS, this creates a new KMS key and stores metadata.
// Returns nil for private key since it's not extractable from KMS.
func (b *Backend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	// Capabilities declares no post-quantum parameter set. Refuse one here,
	// before KeyAlgorithm is read: a classical key must not be created in
	// place of the post-quantum key asked for.
	if attrs.QuantumAttributes != nil {
		return nil, &errs.Detail{Err: backend.ErrNotSupported, Detail: fmt.Sprintf("post-quantum key generation: %s", attrs.QuantumAttributes.Algorithm)}
	}

	var err error
	switch attrs.KeyAlgorithm {
	case x509.RSA:
		_, err = b.GenerateRSA(ctx, attrs)
	case x509.ECDSA:
		_, err = b.GenerateECDSA(ctx, attrs)
	default:
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: attrs.KeyAlgorithm.String()}
	}

	if err != nil {
		return nil, err
	}

	// Return nil for private key since it's not extractable from KMS
	// Callers should use Signer() or Decrypter() instead
	return nil, nil
}

// GenerateRSA creates a new RSA signing key in GCP KMS.
func (b *Backend) GenerateRSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	b.mu.Lock()

	if b.client == nil {
		b.mu.Unlock()
		return nil, ErrNotInitialized
	}

	if attrs == nil || attrs.KeyAlgorithm != x509.RSA {
		b.mu.Unlock()
		return nil, backend.ErrInvalidAttributes
	}

	algorithm, err := rsaSignAlgorithm(attrs)
	if err != nil {
		b.mu.Unlock()
		return nil, err
	}

	req := &kmspb.CreateCryptoKeyRequest{
		Parent:      b.config.KeyRingName(),
		CryptoKeyId: attrs.CN,
		CryptoKey: &kmspb.CryptoKey{
			Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
				Algorithm: algorithm,
			},
			Labels: ownerLabels(map[string]string{"created-by": "go-xkms"}, attrs.TenantID),
		},
	}

	// Create is create-only: Cloud KMS answers AlreadyExists for a name in
	// use, whoever owns it, and the owner labels go on the key in this
	// call (go-xkms#3292).
	cryptoKey, err := b.client.CreateCryptoKey(ctx, req)
	if err != nil {
		b.mu.Unlock()
		if status.Code(err) == codes.AlreadyExists {
			return nil, &errs.Detail{Err: ErrKeyAlreadyExists, Detail: attrs.CN}
		}
		return nil, &errs.Wrapped{Msg: "failed to create RSA key", Err: err}
	}

	// Wait for the key to be enabled (GCP KMS keys start in PENDING_GENERATION state).
	keyVersionName, err := b.versionNameFor(ctx, cryptoKey, initialVersionStates)
	if err != nil {
		b.mu.Unlock()
		return nil, err
	}
	if err := b.waitForKeyEnabled(ctx, keyVersionName, 30*time.Second); err != nil {
		b.mu.Unlock()
		return nil, &errs.Wrapped{Msg: "key creation failed", Err: err}
	}
	b.versionCache.Store(attrs.CN, keyVersionName)

	// Store metadata
	metadata := map[string]interface{}{
		"key_name":      cryptoKey.Name,
		"algorithm":     algorithm.String(),
		"purpose":       cryptoKey.Purpose.String(),
		"cn":            attrs.CN,
		"key_type":      attrs.KeyType.String(), // see ListKeys: read back via types.ParseKeyType (go-xkms#705)
		"key_algorithm": attrs.KeyAlgorithm,
		"store_type":    backend.STORE_GCPKMS,
	}
	bindTenant(metadata, attrs.TenantID)

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		b.mu.Unlock()
		return nil, &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if b.config.KeyStorage != nil {
		if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, metadataBytes); err != nil {
			b.mu.Unlock()
			return nil, &errs.Wrapped{Msg: "failed to save metadata", Err: err}
		}
	}

	b.mu.Unlock() // Release lock before calling Signer
	return b.Signer(ctx, attrs)
}

// GenerateECDSA creates a new ECDSA signing key in GCP KMS.
func (b *Backend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	b.mu.Lock()

	if b.client == nil {
		b.mu.Unlock()
		return nil, ErrNotInitialized
	}

	if attrs == nil || attrs.KeyAlgorithm != x509.ECDSA {
		b.mu.Unlock()
		return nil, backend.ErrInvalidAttributes
	}

	curve := ecCurve(attrs)
	algorithm, err := mapCurveToAlgorithm(curve)
	if err != nil {
		b.mu.Unlock()
		return nil, err
	}

	req := &kmspb.CreateCryptoKeyRequest{
		Parent:      b.config.KeyRingName(),
		CryptoKeyId: attrs.CN,
		CryptoKey: &kmspb.CryptoKey{
			Purpose: kmspb.CryptoKey_ASYMMETRIC_SIGN,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
				Algorithm: algorithm,
			},
			Labels: ownerLabels(map[string]string{"created-by": "go-xkms"}, attrs.TenantID),
		},
	}

	// Create is create-only: Cloud KMS answers AlreadyExists for a name in
	// use, whoever owns it, and the owner labels go on the key in this
	// call (go-xkms#3292).
	cryptoKey, err := b.client.CreateCryptoKey(ctx, req)
	if err != nil {
		b.mu.Unlock()
		if status.Code(err) == codes.AlreadyExists {
			return nil, &errs.Detail{Err: ErrKeyAlreadyExists, Detail: attrs.CN}
		}
		return nil, &errs.Wrapped{Msg: "failed to create ECDSA key", Err: err}
	}

	// Wait for the key to be enabled (GCP KMS keys start in PENDING_GENERATION state).
	keyVersionName, err := b.versionNameFor(ctx, cryptoKey, initialVersionStates)
	if err != nil {
		b.mu.Unlock()
		return nil, err
	}
	if err := b.waitForKeyEnabled(ctx, keyVersionName, 30*time.Second); err != nil {
		b.mu.Unlock()
		return nil, &errs.Wrapped{Msg: "key creation failed", Err: err}
	}
	b.versionCache.Store(attrs.CN, keyVersionName)

	// Store metadata
	metadata := map[string]interface{}{
		"key_name":      cryptoKey.Name,
		"algorithm":     algorithm.String(),
		"purpose":       cryptoKey.Purpose.String(),
		"cn":            attrs.CN,
		"key_type":      attrs.KeyType.String(), // see ListKeys: read back via types.ParseKeyType (go-xkms#705)
		"key_algorithm": attrs.KeyAlgorithm,
		"store_type":    backend.STORE_GCPKMS,
		"curve":         curve.Params().Name,
	}
	bindTenant(metadata, attrs.TenantID)

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		b.mu.Unlock()
		return nil, &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if b.config.KeyStorage != nil {
		if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, metadataBytes); err != nil {
			b.mu.Unlock()
			return nil, &errs.Wrapped{Msg: "failed to save metadata", Err: err}
		}
	}

	b.mu.Unlock() // Release lock before calling Signer
	return b.Signer(ctx, attrs)
}

// GenerateSymmetricKey creates a new symmetric encryption key in GCP KMS.
//
// GCP KMS only supports AES-256 symmetric keys using the GOOGLE_SYMMETRIC_ENCRYPTION
// algorithm. The key material never leaves GCP infrastructure and can only be used
// through GCP KMS encryption/decryption APIs.
//
// Parameters:
//   - attrs: Key attributes specifying the key identifier (CN), key type, and AES attributes
//
// Returns a SymmetricKey reference (key material remains in KMS) or an error.
func (b *Backend) GenerateSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.client == nil {
		return nil, ErrNotInitialized
	}

	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	if err := attrs.Validate(); err != nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: fmt.Sprintf("%v", err)}
	}

	if !attrs.IsSymmetric() {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("attributes specify asymmetric algorithm %s", attrs.KeyAlgorithm)}
	}

	// GCP KMS only supports 256-bit symmetric keys
	if attrs.SymmetricAlgorithm.KeySize() != 256 {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("GCP KMS only supports AES-256 symmetric keys, got %d-bit", attrs.SymmetricAlgorithm.KeySize())}
	}

	req := &kmspb.CreateCryptoKeyRequest{
		Parent:      b.config.KeyRingName(),
		CryptoKeyId: attrs.CN,
		CryptoKey: &kmspb.CryptoKey{
			Purpose: kmspb.CryptoKey_ENCRYPT_DECRYPT,
			VersionTemplate: &kmspb.CryptoKeyVersionTemplate{
				Algorithm: kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION,
			},
			Labels: ownerLabels(map[string]string{
				"created-by":    "go-xkms",
				"key-type":      strings.ToLower(attrs.KeyType.String()),
				"key-algorithm": string(attrs.SymmetricAlgorithm),
			}, attrs.TenantID),
		},
	}

	// Create is create-only: Cloud KMS answers AlreadyExists for a name in
	// use, whoever owns it, and the owner labels go on the key in this
	// call (go-xkms#3292).
	cryptoKey, err := b.client.CreateCryptoKey(ctx, req)
	if err != nil {
		if status.Code(err) == codes.AlreadyExists {
			return nil, &errs.Detail{Err: ErrKeyAlreadyExists, Detail: attrs.CN}
		}
		return nil, &errs.Wrapped{Msg: "failed to create symmetric key", Err: err}
	}

	// Wait for the key to be enabled (GCP KMS keys start in PENDING_GENERATION state).
	keyVersionName, err := b.versionNameFor(ctx, cryptoKey, initialVersionStates)
	if err != nil {
		return nil, err
	}
	if err := b.waitForKeyEnabled(ctx, keyVersionName, 30*time.Second); err != nil {
		return nil, &errs.Wrapped{Msg: "key creation failed", Err: err}
	}

	// Store metadata
	metadata := map[string]interface{}{
		"key_name":      cryptoKey.Name,
		"algorithm":     cryptoKey.Primary.Algorithm.String(),
		"purpose":       cryptoKey.Purpose.String(),
		"cn":            attrs.CN,
		"key_type":      attrs.KeyType.String(), // see ListKeys: read back via types.ParseKeyType (go-xkms#705)
		"key_algorithm": attrs.KeyAlgorithm,
		"store_type":    backend.STORE_GCPKMS,
	}
	bindTenant(metadata, attrs.TenantID)

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if b.config.KeyStorage != nil {
		if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, metadataBytes); err != nil {
			return nil, &errs.Wrapped{Msg: "failed to save metadata", Err: err}
		}
	}

	// Initialize AEAD tracking options for this key
	if b.tracker != nil {
		aeadOpts := attrs.AEADOptions
		if aeadOpts == nil {
			aeadOpts = types.DefaultAEADOptions()
		}
		trackingKeyID := attrs.ID()
		if err := b.tracker.SetAEADOptions(trackingKeyID, aeadOpts); err != nil {
			// Log warning but don't fail key generation
			fmt.Printf("warning: failed to set AEAD options for key %s: %v\n", trackingKeyID, err)
		}
	}

	// Return a reference key (key material stays in GCP KMS)
	return &gcpKMSSymmetricKey{
		keyName:   cryptoKey.Name,
		algorithm: string(attrs.SymmetricAlgorithm),
		keySize:   256,
	}, nil
}

// GetSymmetricKey retrieves an existing symmetric key from GCP KMS.
//
// This verifies the key exists and returns a SymmetricKey reference.
// The actual key material remains in GCP KMS and cannot be extracted.
func (b *Backend) GetSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.client == nil {
		return nil, ErrNotInitialized
	}

	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	if err := attrs.Validate(); err != nil {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: fmt.Sprintf("%v", err)}
	}

	if !attrs.IsSymmetric() {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("attributes specify asymmetric algorithm %s", attrs.KeyAlgorithm)}
	}

	// Only the owner's tenant uses a key (go-xkms#3322).
	if err := b.checkTenant(ctx, attrs); err != nil {
		return nil, err
	}

	keyName := b.cryptoKeyName(attrs.CN)

	// Only a gRPC NotFound status -- Cloud KMS's signal that the crypto key
	// resource genuinely does not exist -- is reported as ErrKeyNotFound.
	// Any other failure (throttling, a transport fault, an IAM/authorization
	// denial) must not be conflated with "no key yet" (matches GetKey's
	// classification).
	cryptoKey, err := b.client.GetCryptoKey(ctx, &kmspb.GetCryptoKeyRequest{
		Name: keyName,
	})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("failed to get key: %v", err)}
		}
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to get key: %v", err)}
	}

	// Verify this is a symmetric encryption key
	if cryptoKey.Purpose != kmspb.CryptoKey_ENCRYPT_DECRYPT {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("key is not a symmetric encryption key, purpose is %s", cryptoKey.Purpose)}
	}

	return &gcpKMSSymmetricKey{
		keyName:   cryptoKey.Name,
		algorithm: string(attrs.SymmetricAlgorithm),
		keySize:   256, // GCP KMS only supports AES-256
	}, nil
}

// SymmetricEncrypter returns a SymmetricEncrypter for the specified symmetric key.
//
// The encrypter uses GCP KMS APIs for all encryption/decryption operations,
// ensuring the key material never leaves GCP infrastructure.
func (b *Backend) SymmetricEncrypter(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	// Verify key exists
	key, err := b.GetSymmetricKey(ctx, attrs)
	if err != nil {
		return nil, err
	}

	gcpKey, ok := key.(*gcpKMSSymmetricKey)
	if !ok {
		return nil, backend.ErrInvalidKeyType
	}

	return &gcpKMSSymmetricEncrypter{
		backend: b,
		keyName: gcpKey.keyName,
		attrs:   attrs,
	}, nil
}

// Signer returns a crypto.Signer for the specified key.
func (b *Backend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.client == nil {
		return nil, ErrNotInitialized
	}

	// Only the owner's tenant signs with a key (go-xkms#3322).
	if err := b.checkTenant(ctx, attrs); err != nil {
		return nil, err
	}

	// Resolve the current primary key version and pin the signer to it, so
	// Public() always matches the exact version Sign() uses even if the key
	// is rotated later.
	keyName, err := b.resolvePrimaryVersionName(ctx, attrs.CN)
	if err != nil {
		// A key with no enabled version is told apart as Delete tells it:
		// backend.ErrKeyDestroyed when every version is destroyed or
		// scheduled for destruction, the original error otherwise.
		if errors.Is(err, ErrNoUsableVersion) {
			return nil, b.destroyedKeyError(ctx, attrs.CN, err)
		}
		return nil, err
	}

	req := &kmspb.GetPublicKeyRequest{
		Name: keyName,
	}

	// Only a gRPC NotFound status is reported as ErrKeyNotFound; any other
	// failure must not be conflated with "no key yet" (matches GetKey's
	// classification).
	pubKey, err := b.client.GetPublicKey(ctx, req)
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("%s: %v", attrs.CN, err)}
		}
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("%s: %v", attrs.CN, err)}
	}
	if pubKey == nil {
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: attrs.CN + ": no public key"}
	}

	// Parse the PEM-encoded public key
	publicKey, err := parsePublicKey(pubKey.Pem)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse public key", Err: err}
	}

	return &kmsSigner{
		backend:   b,
		keyName:   keyName,
		publicKey: publicKey,
		attrs:     attrs,
		algorithm: pubKey.Algorithm,
	}, nil
}

// Sign performs an asymmetric signing operation using GCP KMS.
func (b *Backend) Sign(attrs *types.KeyAttributes, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.client == nil {
		return nil, ErrNotInitialized
	}

	if len(digest) == 0 {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "digest is empty"}
	}

	ctx := context.Background()
	// Only the owner's tenant signs with a key (go-xkms#3322).
	if err := b.checkTenant(ctx, attrs); err != nil {
		return nil, err
	}
	keyName, err := b.resolvePrimaryVersionName(ctx, attrs.CN)
	if err != nil {
		return nil, err
	}

	return b.signWithVersion(ctx, keyName, digest, opts)
}

// signWithVersion performs an asymmetric signing operation against an
// already-resolved GCP KMS crypto key version resource name. Callers that
// must stay pinned to a specific version (e.g. kmsSigner, which reports a
// Public() key resolved at construction time) call this directly instead of
// going through Sign, which always re-resolves the current primary version.
func (b *Backend) signWithVersion(ctx context.Context, keyName string, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	// Build the digest structure based on the hash algorithm
	var digestMsg *kmspb.Digest
	if opts != nil {
		switch opts.HashFunc() {
		case crypto.SHA256:
			digestMsg = &kmspb.Digest{
				Digest: &kmspb.Digest_Sha256{Sha256: digest},
			}
		case crypto.SHA384:
			digestMsg = &kmspb.Digest{
				Digest: &kmspb.Digest_Sha384{Sha384: digest},
			}
		case crypto.SHA512:
			digestMsg = &kmspb.Digest{
				Digest: &kmspb.Digest_Sha512{Sha512: digest},
			}
		default:
			return nil, &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("unsupported hash algorithm %v", opts.HashFunc())}
		}
	} else {
		// Default to SHA256
		digestMsg = &kmspb.Digest{
			Digest: &kmspb.Digest_Sha256{Sha256: digest},
		}
	}

	req := &kmspb.AsymmetricSignRequest{
		Name:   keyName,
		Digest: digestMsg,
	}

	// Add digest CRC32C checksum for data integrity. digestMsg is always
	// non-nil here: every path through the switch above either sets it or
	// returns (SA4031).
	req.DigestCrc32C = wrapperspb.Int64(int64(crc32c(digest)))

	resp, err := b.client.AsymmetricSign(ctx, req)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to sign", Err: err}
	}

	// Verify the response checksum
	if resp.SignatureCrc32C != nil && resp.SignatureCrc32C.Value != int64(crc32c(resp.Signature)) {
		return nil, &errs.Message{Msg: "signature checksum mismatch"}
	}

	return resp.Signature, nil
}

// Verify verifies a signature using the public key from GCP KMS.
func (b *Backend) Verify(attrs *types.KeyAttributes, digest, signature []byte) error {
	if len(digest) == 0 {
		return &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "digest is empty"}
	}

	if len(signature) == 0 {
		// An empty signature verifies under no key: a rejection, not a fault.
		return backend.RejectSignature(&errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "signature is empty"})
	}

	// Get the public key
	pubKeyPEM, err := b.Get(attrs, backend.FSEXT_PUBLIC_PEM)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to get public key", Err: err}
	}

	publicKey, err := parsePublicKey(string(pubKeyPEM))
	if err != nil {
		return &errs.Wrapped{Msg: "failed to parse public key", Err: err}
	}

	// Determine the hash algorithm to use (default to SHA256)
	hash := attrs.Hash
	if hash == 0 {
		hash = crypto.SHA256
	}

	// Map backend hash to crypto.Hash
	var cryptoHash crypto.Hash
	switch hash {
	case crypto.SHA256:
		cryptoHash = crypto.SHA256
	case crypto.SHA384:
		cryptoHash = crypto.SHA384
	case crypto.SHA512:
		cryptoHash = crypto.SHA512
	default:
		return &errs.Detail{Err: backend.ErrInvalidAlgorithm, Detail: fmt.Sprintf("unsupported hash algorithm %s", hash)}
	}

	// Verify based on key type
	switch pub := publicKey.(type) {
	case *rsa.PublicKey:
		// RSA verification
		if err := rsa.VerifyPKCS1v15(pub, cryptoHash, digest, signature); err != nil {
			return backend.RejectSignature(err)
		}
		return nil
	case *ecdsa.PublicKey:
		// ECDSA verification
		if !ecdsa.VerifyASN1(pub, digest, signature) {
			return backend.RejectSignature(&errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "signature verification failed"})
		}
		return nil
	default:
		return &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: "unknown public key type"}
	}
}

// GetKey retrieves an existing private key by its attributes.
// For GCP KMS, this verifies the key exists and returns nil for private key.
func (b *Backend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.client == nil {
		return nil, ErrNotInitialized
	}

	// The key exists and is the caller's when its CryptoKey carries the
	// caller's owner label (go-xkms#3292): checkTenant reads it. Only a
	// gRPC NotFound status -- Cloud KMS's signal that the crypto key
	// resource genuinely does not exist -- is reported as ErrKeyNotFound.
	// Any other failure (throttling, a transport fault, an
	// IAM/authorization denial) must not be conflated with "no key yet":
	// getOrGenerateCAKey relies on that distinction to decide whether
	// generating a replacement key is safe. The metadata record is not
	// consulted: a key whose record was lost is still its owner's.
	if err := b.checkTenant(ctx, attrs); err != nil {
		return nil, err
	}
	// A key whose versions are all destroyed or scheduled for destruction
	// keeps its CryptoKey and labels, but is no usable key: ErrKeyDestroyed.
	versions, err := b.client.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{Parent: b.cryptoKeyName(attrs.CN)})
	if err != nil {
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to list versions of key %s: %v", attrs.CN, err)}
	}
	if len(versions) > 0 && !slices.ContainsFunc(versions, func(v *kmspb.CryptoKeyVersion) bool {
		return v.State != kmspb.CryptoKeyVersion_DESTROYED && v.State != kmspb.CryptoKeyVersion_DESTROY_SCHEDULED
	}) {
		return nil, &errs.Detail{Err: backenderr.ErrKeyDestroyed, Detail: attrs.CN}
	}

	// Return nil for private key since it's not extractable from KMS
	// Callers should use Signer() or Decrypter() instead
	return nil, nil
}

var _ types.KeyAdopter = (*Backend)(nil)

// AdoptKey brings a Cloud KMS signing or symmetric key made outside go-xkms
// (or before go-xkms wrote owner labels, which answers ErrKeyNotAdopted
// until it is adopted) under it, for
// a key under external custody (row ca-continuity, #3061). It is the system
// administrator's call: the caller names the tenant the key is for in
// attrs.TenantID ("" is the system tenant), and the service layer admits
// only the system administrator to it. The key is found by its fixed name,
// the key ring and attrs.CN; it must be an ASYMMETRIC_SIGN key with the
// algorithm attrs ask for, an RSA ASYMMETRIC_DECRYPT key of the size attrs
// ask for (adopted with the purpose it has, see rsaAdoptPurpose), or for symmetric attributes an ENCRYPT_DECRYPT
// GOOGLE_SYMMETRIC_ENCRYPTION key, and have an enabled version, else
// ErrAdoptedKeyMismatch and nothing is written. With no key of that name it
// returns ErrKeyNotFound. A key that already carries a label of ours is
// go-xkms's, a tenant's or the system's: adopting it again would move it,
// so it is refused with ErrKeyTenantMismatch (go-xkms#3292). AdoptKey writes
// the owner labels on the CryptoKey (UpdateCryptoKey with an update mask on
// labels) and the record GenerateRSA or GenerateECDSA would have written. It
// never creates a key. A non-nil expected public key is compared with the
// public key of the version every use selects before the label write: a
// mismatch is ErrAdoptedKeyMismatch and nothing is written. A symmetric key
// has no public key: a non-nil expected is refused for it with
// backend.ErrNotSupported.
func (b *Backend) AdoptKey(ctx context.Context, attrs *types.KeyAttributes, expected crypto.PublicKey) error {
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}
	if err := ctx.Err(); err != nil {
		return err
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client == nil {
		return ErrNotInitialized
	}

	var (
		want        kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
		wantPurpose = kmspb.CryptoKey_ASYMMETRIC_SIGN
		curve       string
		err         error
	)
	switch {
	case attrs.IsSymmetric():
		if expected != nil {
			return &errs.Detail{Err: backend.ErrNotSupported, Detail: fmt.Sprintf("adopt: symmetric key %q has no public key to compare with the expected one", attrs.CN)}
		}
		// Cloud KMS holds every symmetric key as GOOGLE_SYMMETRIC_ENCRYPTION
		// (AES-256-GCM); GenerateSymmetricKey makes no other.
		wantPurpose = kmspb.CryptoKey_ENCRYPT_DECRYPT
		want = kmspb.CryptoKeyVersion_GOOGLE_SYMMETRIC_ENCRYPTION
	case attrs.KeyAlgorithm == x509.RSA:
		want, err = rsaSignAlgorithm(attrs)
	case attrs.KeyAlgorithm == x509.ECDSA:
		c := ecCurve(attrs)
		curve = c.Params().Name
		want, err = mapCurveToAlgorithm(c)
	default:
		return backend.ErrInvalidAttributes
	}
	if err != nil {
		return err
	}

	updater, ok := b.client.(cryptoKeyUpdater)
	if !ok {
		return &errs.Detail{Err: backend.ErrNotSupported, Detail: "adopt: the Cloud KMS client cannot update a CryptoKey's labels"}
	}

	keyName := b.cryptoKeyName(attrs.CN)
	cryptoKey, err := b.client.GetCryptoKey(ctx, &kmspb.GetCryptoKeyRequest{Name: keyName})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: keyName}
		}
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to get key %s: %v", keyName, err)}
	}
	if cryptoKey == nil {
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("GetCryptoKey returned no key for %s", keyName)}
	}
	// A key the caller's labels already name as owner, with no record, is an
	// adoption interrupted between the label write and the record write: it
	// is finished, for that owner only (go-xkms#3292). Any other labelled
	// key is already owned.
	relabel := true
	if hasOurLabel(cryptoKey.Labels) {
		finish, err := b.adoptionInterrupted(ctx, cryptoKey.Labels, attrs)
		if err != nil {
			return err
		}
		if !finish {
			return &errs.Detail{Err: ErrKeyTenantMismatch, Detail: fmt.Sprintf("key %q is already owned", attrs.CN)}
		}
		relabel = false
	}
	// An RSA key is adopted with the purpose it actually has: an existing
	// ASYMMETRIC_DECRYPT key is adopted as a decryption key of the requested
	// size, unless the request names a signing key; a request for an
	// encryption key accepts only a decryption key.
	got := cryptoKey.GetVersionTemplate().GetAlgorithm()
	decrypt := false
	if attrs.KeyAlgorithm == x509.RSA && !attrs.IsSymmetric() {
		wantPurpose, err = rsaAdoptPurpose(attrs, cryptoKey.Purpose)
		if err != nil {
			return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("%s: %v", keyName, err)}
		}
		// A decryption key's algorithm is checked on the version it
		// decrypts with, below: the template describes only future versions.
		decrypt = wantPurpose == kmspb.CryptoKey_ASYMMETRIC_DECRYPT
	}
	if cryptoKey.Purpose != wantPurpose {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("%s has purpose %s, want %s", keyName, cryptoKey.Purpose, wantPurpose)}
	}
	if !decrypt && got != want {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("%s has algorithm %s, want %s", keyName, got, want)}
	}
	// A CryptoKey with no version at all is an empty, pre-provisioned import
	// target: adoption binds it with the owner labels alone, so ImportKey
	// may import the first version into it. It holds no material to check
	// and no usable key, so it gets no record: ImportKey writes that
	// (docs/plans/3292.md n4).
	if empty, err := b.noVersions(ctx, keyName); err != nil {
		return err
	} else if empty {
		if expected != nil {
			return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("%s has no version to hold the expected public key", keyName)}
		}
		if relabel {
			if _, err := updater.UpdateCryptoKey(ctx, &kmspb.UpdateCryptoKeyRequest{
				CryptoKey:  &kmspb.CryptoKey{Name: keyName, Labels: ownerLabels(cryptoKey.Labels, attrs.TenantID)},
				UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}},
			}); err != nil {
				return &errs.Wrapped{Msg: "failed to label the adopted import target", Err: err}
			}
		}
		return nil
	}
	versionName, err := b.versionNameFor(ctx, cryptoKey, signingVersionStates)
	if err != nil {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("%s has no enabled version: %v", keyName, err)}
	}
	// The version every use selects is the one adopted: it must be enabled
	// and of the requested algorithm, whatever the template says of future
	// versions (go-xkms#3292).
	version, err := b.client.GetCryptoKeyVersion(ctx, &kmspb.GetCryptoKeyVersionRequest{Name: versionName})
	if err != nil {
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to get version %s: %v", versionName, err)}
	}
	if version == nil || version.State != kmspb.CryptoKeyVersion_ENABLED {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("version %s is not enabled", versionName)}
	}
	switch {
	case decrypt && !rsaDecryptAlgorithms[rsaKeySize(attrs)][version.Algorithm]:
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("version %s has algorithm %s, want an RSA-OAEP decryption algorithm of %d bits", versionName, version.Algorithm, rsaKeySize(attrs))}
	case decrypt:
		want = version.Algorithm
	case version.Algorithm != want:
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("version %s has algorithm %s, want %s", versionName, version.Algorithm, want)}
	}
	if expected != nil && !attrs.IsSymmetric() {
		if err := b.checkVersionPublicKey(ctx, versionName, expected); err != nil {
			return err
		}
	}

	// The owner is written on the CryptoKey itself: every use reads it from
	// there (go-xkms#3292).
	if relabel {
		if _, err := updater.UpdateCryptoKey(ctx, &kmspb.UpdateCryptoKeyRequest{
			CryptoKey:  &kmspb.CryptoKey{Name: keyName, Labels: ownerLabels(cryptoKey.Labels, attrs.TenantID)},
			UpdateMask: &fieldmaskpb.FieldMask{Paths: []string{"labels"}},
		}); err != nil {
			return &errs.Wrapped{Msg: "failed to label the adopted key", Err: err}
		}
	}

	metadata := map[string]interface{}{
		"key_name":      cryptoKey.Name,
		"algorithm":     want.String(),
		"purpose":       cryptoKey.Purpose.String(),
		"cn":            attrs.CN,
		"key_type":      attrs.KeyType.String(), // see ListKeys: read back via types.ParseKeyType (go-xkms#705)
		"key_algorithm": attrs.KeyAlgorithm,
		"store_type":    backend.STORE_GCPKMS,
	}
	if curve != "" {
		metadata["curve"] = curve
	}
	bindTenant(metadata, attrs.TenantID)
	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}
	if b.config.KeyStorage != nil {
		if err := storage.SaveKey(ctx, b.config.KeyStorage, attrs.CN, metadataBytes); err != nil {
			return &errs.Wrapped{Msg: "failed to save metadata", Err: err}
		}
	}
	b.versionCache.Store(attrs.CN, versionName)
	return nil
}

// noVersions reports whether the CryptoKey keyName has no version in any
// state: an empty import target.
func (b *Backend) noVersions(ctx context.Context, keyName string) (bool, error) {
	versions, err := b.client.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{Parent: keyName})
	if err != nil {
		return false, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to list versions of key %s: %v", keyName, err)}
	}
	return len(versions) == 0, nil
}

// GetSignerByID retrieves a crypto.Signer for the specified key by name.
func (b *Backend) GetSignerByID(keyID string) (crypto.Signer, error) {
	attrs := &types.KeyAttributes{
		CN:        keyID,
		KeyType:   backend.KEY_TYPE_SIGNING,
		StoreType: backend.STORE_GCPKMS,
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
		StoreType: backend.STORE_GCPKMS,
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
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}

	b.mu.Lock()
	defer b.mu.Unlock()
	if b.client == nil {
		return ErrNotInitialized
	}

	// Only the owner's tenant deletes a key (go-xkms#3322). Checked under
	// b.mu, with the destroy, so the record it reads is the one in force.
	if err := b.checkTenant(ctx, attrs); err != nil {
		return err
	}

	// Destroy the key versions. Not through Delete, which takes b.mu.
	if err := b.destroyKey(ctx, attrs); err != nil {
		return err
	}

	// Remove metadata only once the key is destroyed: a failed destroy
	// leaves the key bound to its tenant. Best-effort: the key may not have
	// metadata stored.
	if b.config.KeyStorage != nil {
		_ = storage.DeleteKey(ctx, b.config.KeyStorage, attrs.CN) // best-effort metadata cleanup; see comment above -- the explicit `_ =` already satisfies errcheck
	}
	return nil
}

// ListKeys returns attributes for all keys managed by this backend.
func (b *Backend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.client == nil {
		return nil, ErrNotInitialized
	}

	// List all crypto keys from GCP KMS
	req := &kmspb.ListCryptoKeysRequest{
		Parent: b.config.KeyRingName(),
	}

	keys, err := b.client.ListCryptoKeys(ctx, req)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to list crypto keys", Err: err}
	}

	var allKeys []*types.KeyAttributes

	// Reconstruct KeyAttributes for each key
	for _, key := range keys {
		// Extract key ID from the full name
		// Format: projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{keyId}
		parts := splitKeyName(key.Name)
		if len(parts) == 0 {
			continue
		}
		keyID := parts[len(parts)-1]

		attrs := &types.KeyAttributes{
			CN:        keyID,
			StoreType: backend.STORE_GCPKMS,
		}

		// A key's owner is the label on its CryptoKey (go-xkms#3292). The
		// label holds a hash of the tenant ID, so the tenant named in the
		// key's metadata record (none: the system tenant) is listed only
		// when the label names that same tenant: a key without our labels,
		// or whose record names another tenant than its label, is nobody's
		// and is not listed. A record that cannot be read or decoded is an
		// error, never a key with no owner.
		var (
			metadata map[string]interface{}
			found    bool
		)
		if b.config.KeyStorage != nil {
			var err error
			metadata, found, err = b.readKeyRecord(ctx, attrs.CN)
			if err != nil {
				return nil, err
			}
		}
		tenant, err := recordOwner(attrs.CN, metadata)
		if err != nil {
			return nil, err
		}
		if checkOwnerLabels(attrs.CN, key.Labels, tenant) != nil {
			continue
		}
		attrs.TenantID = tenant
		if found {
			// Extract key type
			if keyTypeStr, ok := metadata["key_type"].(string); ok {
				attrs.KeyType = types.ParseKeyType(keyTypeStr)
			}
			// Extract key algorithm - stored as x509.PublicKeyAlgorithm int
			if keyAlgFloat, ok := metadata["key_algorithm"].(float64); ok {
				attrs.KeyAlgorithm = x509.PublicKeyAlgorithm(keyAlgFloat)
			}
		}

		// If metadata is not available, infer from KMS key properties. The
		// version template, unlike the primary, is set on asymmetric keys too.
		if attrs.KeyAlgorithm == 0 && key.VersionTemplate != nil {
			switch key.VersionTemplate.Algorithm {
			case kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
				kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_3072_SHA256,
				kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA256,
				kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256,
				kmspb.CryptoKeyVersion_RSA_SIGN_PSS_3072_SHA256,
				kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA256,
				kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256,
				kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_3072_SHA256,
				kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_4096_SHA256:
				attrs.KeyAlgorithm = x509.RSA
			case kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
				kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384:
				attrs.KeyAlgorithm = x509.ECDSA
			}
		}

		// The signature algorithm tells callers the padding scheme (PKCS#1
		// v1.5 or PSS) and hash. It is the algorithm of the exact version
		// Signer pins, read from that version's public key: the template
		// names only what a future version gets, and the active version may
		// use another padding. Every GCP signing key fixes its scheme, so it
		// is never guessed from the primary or the template, and never left
		// empty (empty means "chosen per operation"). A key Cloud KMS
		// reports has no usable pinned version (destroyed, no longer
		// enabled), or whose scheme x509 has no name for, is listed as
		// types.UnsupportedSignatureAlgorithm: callers refuse that key, and
		// the rest of the ring stays usable. A read of the version or its
		// public key that fails (a permission this caller lacks on one key,
		// throttling) is confined to that key the same way: the key is
		// listed as types.UnsupportedSignatureAlgorithm, never with an
		// unread scheme, and its siblings stay usable. The read error is not
		// lost: Signer reads the key's version itself, so a use of the key
		// returns it (#3468).
		if key.Purpose == kmspb.CryptoKey_ASYMMETRIC_SIGN {
			alg, err := b.pinnedSignatureAlgorithm(ctx, keyID)
			if err != nil {
				alg = types.UnsupportedSignatureAlgorithm
			}
			attrs.SignatureAlgorithm = alg
		} else if key.Primary != nil {
			attrs.SignatureAlgorithm = signatureAlgorithm(key.Primary.Algorithm)
		}

		if attrs.KeyType == 0 {
			switch key.Purpose {
			case kmspb.CryptoKey_ASYMMETRIC_SIGN:
				attrs.KeyType = backend.KEY_TYPE_SIGNING
			case kmspb.CryptoKey_ASYMMETRIC_DECRYPT:
				attrs.KeyType = backend.KEY_TYPE_ENCRYPTION
			case kmspb.CryptoKey_ENCRYPT_DECRYPT:
				attrs.KeyType = backend.KEY_TYPE_ENCRYPTION
			}
		}

		// An ENCRYPT_DECRYPT key is the AES-256-GCM key GenerateSymmetricKey
		// creates (GOOGLE_SYMMETRIC_ENCRYPTION); its listed attributes name
		// that algorithm so GetSymmetricKey accepts them for any tenant.
		if key.Purpose == kmspb.CryptoKey_ENCRYPT_DECRYPT {
			attrs.SymmetricAlgorithm = types.SymmetricAES256GCM
		}

		// Exportable is unconditionally false and Sensitive is unconditionally
		// true for every key this backend enumerates (go-xkms#932).
		// Capabilities().Export is false unconditionally, and
		// ExportKey/ExportKeyMaterial (gcpkms_importexport.go) both refuse
		// every key with backend.ErrExportNotSupported regardless of policy:
		// GCP KMS exposes no API to release private key material for any
		// protection level or import method, so Exportable=true would be a
		// promise this backend cannot keep for any key it manages.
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

// adoptionInterrupted reports whether a labelled CryptoKey is an adoption by
// the caller that stopped before its record was written: the labels name the
// caller as owner and no record of the key exists, or only the pre-upgrade
// record bound to no tenant (go-xkms#3292). Without a key store there
// is no record to finish.
func (b *Backend) adoptionInterrupted(ctx context.Context, labels map[string]string, attrs *types.KeyAttributes) (bool, error) {
	if b.config.KeyStorage == nil || checkOwnerLabels(attrs.CN, labels, attrs.TenantID) != nil {
		return false, nil
	}
	record, found, err := b.readKeyRecord(ctx, attrs.CN)
	if err != nil {
		return false, err
	}
	if !found {
		return true, nil
	}
	// The pre-upgrade record, bound to no tenant, is still at the CN: the
	// labels were written and the record was not yet replaced. That is an
	// incomplete migration, finished for the owner the labels name.
	_, bound := record[tenantBoundField]
	_, owned := record[tenantIDField]
	return !bound && !owned, nil
}

// readKeyRecord reads and decodes the metadata record of the key named cn;
// found is false when there is none. A record that cannot be read or decoded
// is ErrKeyRetrievalFailed: the key's owner is unknown, so it is never
// treated as no tenant's key.
func (b *Backend) readKeyRecord(ctx context.Context, cn string) (metadata map[string]interface{}, found bool, err error) {
	data, err := storage.GetKey(ctx, b.config.KeyStorage, cn)
	if err != nil {
		if errors.Is(err, storage.ErrNotFound) {
			return nil, false, nil
		}
		return nil, false, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to read key metadata for %q", cn), Cause: err}
	}
	// The file and Pebble stores answer an absent key with no data and no
	// error (pkg/storage/constructors.go): that is an absent record, as
	// ErrNotFound is, not a malformed one.
	if data == nil {
		return nil, false, nil
	}
	if err := json.Unmarshal(data, &metadata); err != nil {
		return nil, true, &errs.Joined{Lead: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("corrupt metadata record for %q", cn), Cause: err}
	}
	return metadata, true, nil
}

// recordOwner returns the tenant the metadata record of the key named cn is
// bound to: its tenant_id, or "" when it has none. A non-string tenant_id is
// ErrKeyRetrievalFailed.
func recordOwner(cn string, metadata map[string]interface{}) (string, error) {
	v, present := metadata[tenantIDField]
	if !present {
		return "", nil
	}
	owner, ok := v.(string)
	if !ok {
		return "", &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("metadata record for %q has a non-string tenant_id", cn)}
	}
	return owner, nil
}

// The labels every CryptoKey this backend creates carries, set in the
// CreateCryptoKey call itself (go-xkms#3292): ownerLabel names the owning
// tenant by ownerHash, and managedLabel says the key is go-xkms's. Every use
// reads them from the CryptoKey it is about to use; a CryptoKey without them
// is refused for every caller, and the metadata record never decides.
const (
	ownerLabel        = "xkms-owner"
	managedLabel      = "xkms-managed"
	managedLabelValue = "go-xkms"
)

// ownerHash returns the fixed-length lower-case owner label value of tenant
// ("" is the system tenant): 32 hex digits of a SHA-256 of the tenant ID, a
// valid Cloud KMS label value whatever the tenant ID holds.
func ownerHash(tenant string) string {
	sum := sha256.Sum256([]byte("go-xkms-tenant\x00" + tenant))
	return hex.EncodeToString(sum[:16])
}

// ownerLabels returns labels with the owner and managed labels of tenant
// added.
func ownerLabels(labels map[string]string, tenant string) map[string]string {
	out := make(map[string]string, len(labels)+2)
	maps.Copy(out, labels)
	out[ownerLabel] = ownerHash(tenant)
	out[managedLabel] = managedLabelValue
	return out
}

// hasOurLabel reports whether labels carry a label of ours.
func hasOurLabel(labels map[string]string) bool {
	_, owner := labels[ownerLabel]
	_, managed := labels[managedLabel]
	return owner || managed
}

// checkOwnerLabels refuses with ErrKeyTenantMismatch a caller whose tenant
// the labels of the CryptoKey named cn do not name as owner. A key with no
// go-xkms label at all is ErrKeyNotAdopted for every caller, the system
// tenant included, until a system administrator adopts it (go-xkms#3292).
func checkOwnerLabels(cn string, labels map[string]string, tenant string) error {
	if !hasOurLabel(labels) {
		return &errs.Joined{Lead: ErrKeyNotAdopted, Detail: fmt.Sprintf("key %q carries no go-xkms owner label", cn), Cause: ErrKeyTenantMismatch}
	}
	owner, ok := labels[ownerLabel]
	if labels[managedLabel] != managedLabelValue || !ok || owner != ownerHash(tenant) {
		return &errs.Detail{Err: ErrKeyTenantMismatch, Detail: fmt.Sprintf("key %q", cn)}
	}
	return nil
}

// checkTenant reads the CryptoKey of attrs.CN and refuses with
// ErrKeyTenantMismatch a caller its labels do not name as owner
// (checkOwnerLabels). A missing CryptoKey is ErrKeyNotFound; any other
// failure to read it is ErrKeyRetrievalFailed. Every use of a key (get,
// sign, decrypt, encrypt, import, rotate, delete) calls it before it
// touches the key or its record. A key whose versions are all destroyed or
// scheduled for destruction keeps its CryptoKey and its labels, so it stays
// its owner's and every other caller is refused here.
func (b *Backend) checkTenant(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}
	keyName := b.cryptoKeyName(attrs.CN)
	cryptoKey, err := b.client.GetCryptoKey(ctx, &kmspb.GetCryptoKeyRequest{Name: keyName})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("%s: %v", attrs.CN, err)}
		}
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to get key %s: %v", attrs.CN, err)}
	}
	if cryptoKey == nil {
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("GetCryptoKey returned no key for %s", keyName)}
	}
	return checkOwnerLabels(attrs.CN, cryptoKey.Labels, attrs.TenantID)
}

// Decrypter returns a crypto.Decrypter for the key identified by attrs.
func (b *Backend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	if attrs == nil {
		return nil, backend.ErrInvalidAttributes
	}

	b.mu.RLock()
	defer b.mu.RUnlock()

	if b.client == nil {
		return nil, ErrNotInitialized
	}

	// Only RSA keys with ASYMMETRIC_DECRYPT purpose support decryption
	if attrs.KeyAlgorithm != x509.RSA {
		return nil, &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: "only RSA keys support decryption in GCP KMS"}
	}

	// Only the owner's tenant decrypts with a key (go-xkms#3322).
	if err := b.checkTenant(ctx, attrs); err != nil {
		return nil, err
	}

	// Resolve the current primary key version and pin the decrypter to it,
	// so Public() always matches the exact version Decrypt() uses even if
	// the key is rotated later.
	keyName, err := b.resolvePrimaryVersionName(ctx, attrs.CN)
	if err != nil {
		return nil, err
	}

	req := &kmspb.GetPublicKeyRequest{
		Name: keyName,
	}

	// Only a gRPC NotFound status is reported as ErrKeyNotFound; any other
	// failure must not be conflated with "no key yet" (matches GetKey's
	// classification).
	pubKey, err := b.client.GetPublicKey(ctx, req)
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("%s: %v", attrs.CN, err)}
		}
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("%s: %v", attrs.CN, err)}
	}

	// Verify the key supports decryption
	switch pubKey.Algorithm {
	case kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_3072_SHA256,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_4096_SHA256,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA1,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_3072_SHA1,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_4096_SHA1:
		// Valid decryption algorithm
	default:
		return nil, &errs.Detail{Err: backend.ErrOperationNotSupported, Detail: fmt.Sprintf("key does not support decryption, algorithm is %s", pubKey.Algorithm)}
	}

	// Parse the PEM-encoded public key
	publicKey, err := parsePublicKey(pubKey.Pem)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse public key", Err: err}
	}

	return &kmsDecrypter{
		backend:   b,
		keyName:   keyName,
		publicKey: publicKey,
		attrs:     attrs,
	}, nil
}

// RotateKey rotates/updates a key identified by attrs.
// For GCP KMS, this creates a new key version and sets it as primary.
func (b *Backend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return backend.ErrInvalidAttributes
	}

	b.mu.Lock()
	defer b.mu.Unlock()

	if b.client == nil {
		return ErrNotInitialized
	}

	// Only the owner's tenant rotates a key (go-xkms#3322).
	if err := b.checkTenant(ctx, attrs); err != nil {
		return err
	}

	keyName := b.cryptoKeyName(attrs.CN)

	// Create a new crypto key version. The owner labels stay on the
	// CryptoKey: labels are a field of the CryptoKey resource, not of its
	// versions (Cloud KMS "Labeling keys",
	// https://cloud.google.com/kms/docs/labeling-keys; the
	// CryptoKeyVersion resource has no labels field), so a new version
	// neither carries nor changes them (go-xkms#3292).
	createReq := &kmspb.CreateCryptoKeyVersionRequest{
		Parent: keyName,
		CryptoKeyVersion: &kmspb.CryptoKeyVersion{
			State: kmspb.CryptoKeyVersion_ENABLED,
		},
	}

	newVersion, err := b.client.CreateCryptoKeyVersion(ctx, createReq)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to create new key version", Err: err}
	}

	if !attrs.IsSymmetric() {
		// Asymmetric keys have no primary version in Cloud KMS:
		// UpdateCryptoKeyPrimaryVersion is rejected for them. The new
		// version is generated asynchronously, so wait until it is enabled
		// and then select it for later sign, decrypt and public-key calls.
		if newVersion.State != kmspb.CryptoKeyVersion_ENABLED {
			if err := b.waitForKeyEnabled(ctx, newVersion.Name, 30*time.Second); err != nil {
				return &errs.Wrapped{Msg: "new key version did not become enabled", Err: err}
			}
		}
		b.versionCache.Store(attrs.CN, newVersion.Name)
		return nil
	}

	// Set the new version as primary
	updateReq := &kmspb.UpdateCryptoKeyPrimaryVersionRequest{
		Name:               keyName,
		CryptoKeyVersionId: extractVersionID(newVersion.Name),
	}

	updatedKey, err := b.client.UpdateCryptoKeyPrimaryVersion(ctx, updateReq)
	if err != nil {
		return &errs.Wrapped{Msg: "failed to set new version as primary", Err: err}
	}

	// Advance the cached primary version immediately so subsequent
	// encrypt and decrypt operations use the newly promoted version
	// instead of the one resolved before rotation.
	if updatedKey.Primary != nil && updatedKey.Primary.Name != "" {
		b.versionCache.Store(attrs.CN, updatedKey.Primary.Name)
	} else {
		b.versionCache.Store(attrs.CN, newVersion.Name)
	}

	// Reset AEAD tracking after successful rotation
	if b.tracker != nil && attrs.IsSymmetric() {
		trackingKeyID := attrs.ID()
		if err := b.tracker.ResetTracking(trackingKeyID); err != nil {
			// Log but don't fail the rotation - tracking reset is not critical
			// The rotation has already succeeded in GCP KMS
			fmt.Printf("warning: failed to reset AEAD tracking after key rotation: %v\n", err)
		}
	}

	return nil
}

// Client returns the underlying KMS client (for testing purposes).
func (b *Backend) Client() KMSClient {
	b.mu.RLock()
	defer b.mu.RUnlock()
	return b.client
}

// resolvePrimaryVersionName resolves the full resource name of keyID's
// current primary crypto key version, consulting a per-key cache before
// calling GetCryptoKey. The cache is populated here and kept current by
// RotateKey (and by key creation, which already knows its own primary
// version), so callers observe rotations instead of a version pinned
// forever at key-creation time.
//
// Callers that must stay pinned to a specific version regardless of later
// rotations (e.g. a previously constructed Signer or Decrypter) must not
// call this method again after construction; they hold the resolved name
// directly instead.
func (b *Backend) resolvePrimaryVersionName(ctx context.Context, keyID string) (string, error) {
	if cached, ok := b.versionCache.Load(keyID); ok {
		return cached.(string), nil
	}

	// Only a gRPC NotFound status -- Cloud KMS's signal that the crypto key
	// resource genuinely does not exist -- is reported as ErrKeyNotFound.
	// Any other failure (throttling, a transport fault, an IAM/authorization
	// denial) must not be conflated with "no key yet" (matches GetKey's
	// classification).
	cryptoKey, err := b.client.GetCryptoKey(ctx, &kmspb.GetCryptoKeyRequest{
		Name: b.cryptoKeyName(keyID),
	})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return "", &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("%s: %v", keyID, err)}
		}
		return "", &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("%s: %v", keyID, err)}
	}

	versionName, err := b.versionNameFor(ctx, cryptoKey, signingVersionStates)
	if err != nil {
		return "", err
	}

	b.versionCache.Store(keyID, versionName)
	return versionName, nil
}

// pinnedSignatureAlgorithm returns the signature algorithm of the version
// Signer pins for the signing key keyID, read from that version's public
// key. It returns types.UnsupportedSignatureAlgorithm only on what Cloud KMS
// states about the key: no enabled version, a version no longer enabled or
// gone (NotFound, FailedPrecondition), or an algorithm x509 has no name for.
// That failure is confined to this key, and the key is never reported as
// one whose scheme is chosen per operation. A read that fails for any other
// reason (a transport fault, throttling, an authorization denial, an empty
// reply, a version name Cloud KMS reports malformed) says nothing about the key: it is returned as
// ErrKeyRetrievalFailed, never turned into an algorithm.
func (b *Backend) pinnedSignatureAlgorithm(ctx context.Context, keyID string) (x509.SignatureAlgorithm, error) {
	versionName, err := b.resolvePrimaryVersionName(ctx, keyID)
	switch {
	case err == nil:
	case errors.Is(err, ErrKeyRetrievalFailed):
		return x509.UnknownSignatureAlgorithm, err
	case errors.Is(err, backend.ErrKeyNotFound), errors.Is(err, ErrNoUsableVersion), errors.Is(err, ErrNoPrimaryVersion):
		// What Cloud KMS states about the key: gone, or no enabled version.
		return types.UnsupportedSignatureAlgorithm, nil
	default:
		// Anything else (a version name Cloud KMS reports malformed,
		// ErrInvalidVersionName) is metadata that could not be read, not a
		// statement that the key is unusable.
		return x509.UnknownSignatureAlgorithm, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("%s: %v", keyID, err)}
	}
	pub, err := b.client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: versionName})
	if err != nil {
		switch status.Code(err) {
		case codes.NotFound, codes.FailedPrecondition:
			return types.UnsupportedSignatureAlgorithm, nil
		}
		return x509.UnknownSignatureAlgorithm, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("%s: %v", versionName, err)}
	}
	if pub == nil {
		return x509.UnknownSignatureAlgorithm, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: versionName + ": no public key"}
	}
	alg := signatureAlgorithm(pub.Algorithm)
	if alg == x509.UnknownSignatureAlgorithm {
		return types.UnsupportedSignatureAlgorithm, nil
	}
	return alg, nil
}

// checkVersionPublicKey fails with ErrAdoptedKeyMismatch unless the public
// key of the CryptoKeyVersion versionName is expected. AdoptKey calls it
// before the label write, so a wrong key is never claimed (go-xkms#3292).
func (b *Backend) checkVersionPublicKey(ctx context.Context, versionName string, expected crypto.PublicKey) error {
	pub, err := b.client.GetPublicKey(ctx, &kmspb.GetPublicKeyRequest{Name: versionName})
	if err != nil {
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to get the public key of %s: %v", versionName, err)}
	}
	if pub == nil {
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("GetPublicKey returned no key for %s", versionName)}
	}
	block, _ := pem.Decode([]byte(pub.Pem))
	if block == nil {
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("the public key of %s is not PEM", versionName)}
	}
	got, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("the public key of %s: %v", versionName, err)}
	}
	eq, ok := expected.(interface{ Equal(crypto.PublicKey) bool })
	if !ok || !eq.Equal(got) {
		return &errs.Detail{Err: ErrAdoptedKeyMismatch, Detail: fmt.Sprintf("version %s does not hold the expected public key", versionName)}
	}
	return nil
}

// initialVersionStates are the states a newly created key's first version
// may be in: Cloud KMS generates it asynchronously, so it can still be
// PENDING_GENERATION when CreateCryptoKey returns.
var initialVersionStates = map[kmspb.CryptoKeyVersion_CryptoKeyVersionState]bool{
	kmspb.CryptoKeyVersion_ENABLED:            true,
	kmspb.CryptoKeyVersion_PENDING_GENERATION: true,
}

// signingVersionStates are the states of a version an existing key may sign,
// decrypt or export its public key with.
var signingVersionStates = map[kmspb.CryptoKeyVersion_CryptoKeyVersionState]bool{
	kmspb.CryptoKeyVersion_ENABLED: true,
}

// versionNameFor returns the CryptoKeyVersion that operations on cryptoKey
// use. Cloud KMS sets CryptoKey.primary only on ENCRYPT_DECRYPT keys: "Keys
// with purpose ENCRYPT_DECRYPT may have a primary. For other keys, this field
// will be omitted" (google.cloud.kms.v1.CryptoKey.primary, kmspb
// resources.pb.go, cloud.google.com/go/kms v1.35.0). An asymmetric key has no
// primary, so its version is the newest one, by version ID, whose state is in
// states; after CreateCryptoKey that is the initial version, 1.
func (b *Backend) versionNameFor(ctx context.Context, cryptoKey *kmspb.CryptoKey, states map[kmspb.CryptoKeyVersion_CryptoKeyVersionState]bool) (string, error) {
	if cryptoKey.Primary != nil && cryptoKey.Primary.Name != "" {
		return cryptoKey.Primary.Name, nil
	}
	if cryptoKey.Purpose == kmspb.CryptoKey_ENCRYPT_DECRYPT {
		return "", &errs.Detail{Err: ErrNoPrimaryVersion, Detail: cryptoKey.Name}
	}

	versions, err := b.client.ListCryptoKeyVersions(ctx, &kmspb.ListCryptoKeyVersionsRequest{
		Parent: cryptoKey.Name,
	})
	if err != nil {
		if status.Code(err) == codes.NotFound {
			return "", &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("%s: %v", cryptoKey.Name, err)}
		}
		return "", &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("%s: %v", cryptoKey.Name, err)}
	}

	newestName, newestID := "", 0
	for _, version := range versions {
		if !states[version.State] {
			continue
		}
		id, err := strconv.Atoi(extractVersionID(version.Name))
		if err != nil {
			return "", &errs.Detail{Err: ErrInvalidVersionName, Detail: version.Name}
		}
		if id > newestID {
			newestName, newestID = version.Name, id
		}
	}
	if newestName == "" {
		return "", &errs.Detail{Err: ErrNoUsableVersion, Detail: cryptoKey.Name}
	}
	return newestName, nil
}

// cryptoKeyName constructs the full resource name for a crypto key.
// Format: projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{key}
func (b *Backend) cryptoKeyName(keyID string) string {
	return fmt.Sprintf("%s/cryptoKeys/%s", b.config.KeyRingName(), keyID)
}

// parsePublicKey parses a PEM-encoded public key.
func parsePublicKey(pemData string) (crypto.PublicKey, error) {
	block, _ := pem.Decode([]byte(pemData))
	if block == nil {
		return nil, &errs.Message{Msg: "failed to decode PEM block"}
	}

	pub, err := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to parse public key", Err: err}
	}

	return pub, nil
}

// crc32c computes the CRC32C checksum used by GCP KMS for data integrity.
// Uses the Castagnoli polynomial as required by GCP KMS.
func crc32c(data []byte) uint32 {
	crc32cTable := crc32.MakeTable(crc32.Castagnoli)
	return crc32.Checksum(data, crc32cTable)
}

// kmsSigner implements crypto.Signer for GCP KMS keys.
type kmsSigner struct {
	backend   *Backend
	keyName   string
	publicKey crypto.PublicKey
	attrs     *types.KeyAttributes
	// algorithm is the key version's signing algorithm; GCP KMS fixes the
	// digest hash per version, so a digest of another hash is refused.
	algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm
}

// KeyStore names the store that holds the key, Google Cloud KMS, so pkg/image
// (image.KMSSigner) accepts this signer as a KMS key.
func (s *kmsSigner) KeyStore() types.StoreType {
	return types.StoreGCPKMS
}

// KMSKey returns the backend's proof of the store that holds the key,
// with this signer as the one that signs (image.KMSSigner).
func (s *kmsSigner) KMSKey() kmsprovenance.Key {
	return kmsprovenance.New(s.KeyStore(), s)
}

// checkHash refuses a digest whose hash differs from the one fixed by the
// key version's algorithm. Algorithms that name no hash accept any digest.
func (s *kmsSigner) checkHash(opts crypto.SignerOpts) error {
	if opts == nil || opts.HashFunc() == 0 {
		return nil
	}
	name := s.algorithm.String()
	var fixed crypto.Hash
	switch {
	case strings.HasSuffix(name, "_SHA256"):
		fixed = crypto.SHA256
	case strings.HasSuffix(name, "_SHA384"):
		fixed = crypto.SHA384
	case strings.HasSuffix(name, "_SHA512"):
		fixed = crypto.SHA512
	default:
		return nil
	}
	if opts.HashFunc() != fixed {
		return &errs.Detail{
			Err:    backend.ErrInvalidAlgorithm,
			Detail: fmt.Sprintf("key version algorithm %s signs %s digests only, not %s", name, fixed, opts.HashFunc()),
		}
	}
	// An RSA version also fixes its padding: a PSS version must not answer
	// a PKCS#1 v1.5 request (rsa-sha2-256) nor a PKCS#1 version a PSS one.
	_, pssRequested := opts.(*rsa.PSSOptions)
	pssVersion := strings.HasPrefix(name, "RSA_SIGN_PSS_")
	pkcs1Version := strings.HasPrefix(name, "RSA_SIGN_PKCS1_")
	if (pssVersion && !pssRequested) || (pkcs1Version && pssRequested) {
		padding := "PKCS#1 v1.5"
		if pssRequested {
			padding = "PSS"
		}
		return &errs.Detail{
			Err:    backend.ErrInvalidAlgorithm,
			Detail: fmt.Sprintf("key version algorithm %s does not sign with %s padding", name, padding),
		}
	}
	return nil
}

// Public returns the public key for this signer.
func (s *kmsSigner) Public() crypto.PublicKey {
	return s.publicKey
}

// Sign signs the digest using GCP KMS. It always targets the key version
// resolved when this signer was constructed, so the signature is always
// verifiable with the key returned by Public(), even if the key has since
// been rotated to a new primary version.
func (s *kmsSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.backend.mu.RLock()
	defer s.backend.mu.RUnlock()

	if s.backend.client == nil {
		return nil, ErrNotInitialized
	}

	if len(digest) == 0 {
		return nil, &errs.Detail{Err: backend.ErrInvalidAttributes, Detail: "digest is empty"}
	}

	if err := s.checkHash(opts); err != nil {
		return nil, err
	}
	return s.backend.signWithVersion(context.Background(), s.keyName, digest, opts)
}

// kmsDecrypter implements crypto.Decrypter for GCP KMS keys.
type kmsDecrypter struct {
	backend   *Backend
	keyName   string
	publicKey crypto.PublicKey
	attrs     *types.KeyAttributes
}

// Public returns the public key for this decrypter.
func (d *kmsDecrypter) Public() crypto.PublicKey {
	return d.publicKey
}

// Decrypt decrypts the ciphertext using GCP KMS.
func (d *kmsDecrypter) Decrypt(rand io.Reader, ciphertext []byte, opts crypto.DecrypterOpts) ([]byte, error) {
	d.backend.mu.RLock()
	defer d.backend.mu.RUnlock()

	if d.backend.client == nil {
		return nil, ErrNotInitialized
	}

	ctx := context.Background()

	req := &kmspb.AsymmetricDecryptRequest{
		Name:       d.keyName,
		Ciphertext: ciphertext,
	}

	// Add ciphertext CRC32C checksum for data integrity
	req.CiphertextCrc32C = wrapperspb.Int64(int64(crc32c(ciphertext)))

	resp, err := d.backend.client.AsymmetricDecrypt(ctx, req)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to decrypt", Err: err}
	}

	// Verify the response checksum
	if resp.PlaintextCrc32C != nil && resp.PlaintextCrc32C.Value != int64(crc32c(resp.Plaintext)) {
		return nil, &errs.Message{Msg: "plaintext checksum mismatch"}
	}

	return resp.Plaintext, nil
}

// mapCurveToAlgorithm maps an elliptic curve to a GCP KMS algorithm.
func mapCurveToAlgorithm(curve elliptic.Curve) (kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, error) {
	name := curve.Params().Name
	algorithm, ok := ecSignAlgorithms[name]
	if !ok {
		return 0, &errs.Detail{Err: ErrUnsupportedCurve, Detail: name}
	}
	return algorithm, nil
}

// rsaSignAlgorithms maps an RSA modulus size to its GCP KMS RSA_SIGN_PKCS1
// algorithm.
var rsaSignAlgorithms = map[int]kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm{
	types.RSAKeySize2048: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
	types.RSAKeySize3072: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_3072_SHA256,
	types.RSAKeySize4096: kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA256,
}

// ecSignAlgorithms maps a NIST curve name to its GCP KMS EC_SIGN algorithm.
// The Cloud KMS CryptoKeyVersionAlgorithm enum defines EC_SIGN algorithms on
// P-256 and P-384 only; there is no P-521 signing algorithm.
var ecSignAlgorithms = map[string]kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm{
	"P-256": kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256,
	"P-384": kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384,
}

// rsaKeySize returns the RSA modulus size attrs requests, defaulting to 2048
// bits.
func rsaKeySize(attrs *types.KeyAttributes) int {
	if attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize != 0 {
		return attrs.RSAAttributes.KeySize
	}
	return types.RSAKeySize2048
}

// ecCurve returns the elliptic curve attrs requests, defaulting to P-256.
func ecCurve(attrs *types.KeyAttributes) elliptic.Curve {
	if attrs.ECCAttributes != nil && attrs.ECCAttributes.Curve != nil {
		return attrs.ECCAttributes.Curve
	}
	return elliptic.P256()
}

// rsaSignAlgorithm maps the RSA key size attrs requests to a GCP KMS
// algorithm.
func rsaSignAlgorithm(attrs *types.KeyAttributes) (kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm, error) {
	keySize := rsaKeySize(attrs)
	algorithm, ok := rsaSignAlgorithms[keySize]
	if !ok {
		return 0, &errs.Detail{Err: ErrUnsupportedKeySize, Detail: fmt.Sprintf("RSA key size %d", keySize)}
	}
	return algorithm, nil
}

// rsaDecryptAlgorithms are the Cloud KMS RSA decryption algorithms an
// adopted ASYMMETRIC_DECRYPT key may have, by key size: those Decrypter
// accepts.
var rsaDecryptAlgorithms = map[int]map[kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm]bool{
	types.RSAKeySize2048: {
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA256: true,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_2048_SHA1:   true,
	},
	types.RSAKeySize3072: {
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_3072_SHA256: true,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_3072_SHA1:   true,
	},
	types.RSAKeySize4096: {
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_4096_SHA256: true,
		kmspb.CryptoKeyVersion_RSA_DECRYPT_OAEP_4096_SHA1:   true,
	},
}

// rsaAdoptPurpose is the purpose an RSA key named by attrs is adopted with,
// given the purpose the existing CryptoKey has: a request for an encryption
// key wants ASYMMETRIC_DECRYPT, a request for a signing key wants
// ASYMMETRIC_SIGN, and any other request takes the key's own purpose when
// it is one of those two.
func rsaAdoptPurpose(attrs *types.KeyAttributes, has kmspb.CryptoKey_CryptoKeyPurpose) (kmspb.CryptoKey_CryptoKeyPurpose, error) {
	switch attrs.KeyType {
	case types.KeyTypeEncryption:
		return kmspb.CryptoKey_ASYMMETRIC_DECRYPT, nil
	case types.KeyTypeSigning:
		return kmspb.CryptoKey_ASYMMETRIC_SIGN, nil
	}
	switch has {
	case kmspb.CryptoKey_ASYMMETRIC_SIGN, kmspb.CryptoKey_ASYMMETRIC_DECRYPT:
		return has, nil
	}
	return 0, fmt.Errorf("purpose %s is not an RSA signing or decryption purpose", has)
}

// signatureAlgorithm maps a GCP KMS key version algorithm to the x509
// signature algorithm it signs with. Non-signing algorithms, and signing
// algorithms x509 has no identifier for, map to UnknownSignatureAlgorithm.
func signatureAlgorithm(algorithm kmspb.CryptoKeyVersion_CryptoKeyVersionAlgorithm) x509.SignatureAlgorithm {
	switch algorithm {
	case kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_2048_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_3072_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA256:
		return x509.SHA256WithRSA
	case kmspb.CryptoKeyVersion_RSA_SIGN_PKCS1_4096_SHA512:
		return x509.SHA512WithRSA
	case kmspb.CryptoKeyVersion_RSA_SIGN_PSS_2048_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_3072_SHA256,
		kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA256:
		return x509.SHA256WithRSAPSS
	case kmspb.CryptoKeyVersion_RSA_SIGN_PSS_4096_SHA512:
		return x509.SHA512WithRSAPSS
	case kmspb.CryptoKeyVersion_EC_SIGN_P256_SHA256:
		return x509.ECDSAWithSHA256
	case kmspb.CryptoKeyVersion_EC_SIGN_P384_SHA384:
		return x509.ECDSAWithSHA384
	default:
		return x509.UnknownSignatureAlgorithm
	}
}

// splitKeyName splits a GCP KMS resource name into its component parts.
// Format: projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{keyId}
func splitKeyName(name string) []string {
	if name == "" {
		return nil
	}
	parts := []string{}
	current := ""
	for _, part := range name {
		if part == '/' {
			if current != "" {
				parts = append(parts, current)
				current = ""
			}
		} else {
			current += string(part)
		}
	}
	if current != "" {
		parts = append(parts, current)
	}
	return parts
}

// extractVersionID extracts the version ID from a crypto key version resource name.
// Format: projects/{project}/locations/{location}/keyRings/{keyRing}/cryptoKeys/{key}/cryptoKeyVersions/{version}
func extractVersionID(name string) string {
	parts := splitKeyName(name)
	if len(parts) > 0 {
		return parts[len(parts)-1]
	}
	return ""
}

// gcpKMSSymmetricKey implements types.SymmetricKey for GCP KMS symmetric keys.
// The key material never leaves GCP KMS infrastructure.
type gcpKMSSymmetricKey struct {
	keyName   string
	algorithm string
	keySize   int
}

func (k *gcpKMSSymmetricKey) Algorithm() string {
	return k.algorithm
}

func (k *gcpKMSSymmetricKey) KeySize() int {
	return k.keySize
}

// Raw returns an error because GCP KMS keys cannot expose raw key material.
// The key material stays in GCP KMS and can only be used through KMS operations.
func (k *gcpKMSSymmetricKey) Raw() ([]byte, error) {
	return nil, &errs.Wrapped{Msg: "GCP KMS symmetric keys do not expose raw key material", Err: backend.ErrNotSupported}
}

// gcpKMSSymmetricEncrypter implements types.SymmetricEncrypter for GCP KMS.
// All encryption/decryption operations are performed within GCP KMS.
type gcpKMSSymmetricEncrypter struct {
	backend *Backend
	keyName string
	attrs   *types.KeyAttributes
}

// Encrypt encrypts plaintext using GCP KMS symmetric encryption.
// The encryption is performed entirely within GCP KMS infrastructure.
//
// AEAD Safety Tracking:
//  1. Checks bytes limit before encryption (prevents exceeding NIST limits)
//  2. GCP KMS manages nonce generation internally (no client-side nonce tracking needed)
//  3. Performs encryption in GCP KMS
//
// Note: Nonce reuse tracking is not applicable since GCP KMS manages nonces server-side.
// Only bytes encrypted tracking is performed to enforce NIST cryptographic limits.
func (e *gcpKMSSymmetricEncrypter) Encrypt(plaintext []byte, opts *types.EncryptOptions) (*types.EncryptedData, error) {
	// GCP KMS returns an opaque ciphertext blob and never exposes the
	// authentication tag, so the tag length is not this backend's to choose.
	if opts != nil {
		if err := aead.RequireDefaultTagSize(opts.TagSize, "GCP KMS"); err != nil {
			return nil, err
		}
		// GCP KMS's Encrypt RPC manages nonce generation server-side and
		// exposes no parameter to override it. A caller-supplied nonce used
		// to be accepted here and silently dropped, which let a caller
		// believe its own nonce discipline governed this encryption when GCP
		// KMS's did instead. Refused outright rather than ignored.
		if opts.Nonce != nil {
			return nil, backend.ErrCallerNonceNotSupported
		}
	}

	e.backend.mu.RLock()
	defer e.backend.mu.RUnlock()

	if e.backend.client == nil {
		return nil, ErrNotInitialized
	}

	// Get key ID for tracking
	keyID := e.attrs.ID()

	// STEP 1: Check bytes limit before encryption
	if e.backend.tracker != nil {
		if err := e.backend.tracker.IncrementBytes(keyID, int64(len(plaintext))); err != nil {
			return nil, &errs.Affix{Prefix: "AEAD safety check failed: ", Err: err, Suffix: " (consider rotating this key)"}
		}
	}

	ctx := context.Background()

	req := &kmspb.EncryptRequest{
		Name:      e.keyName,
		Plaintext: plaintext,
	}

	// Add additional authenticated data if provided
	if opts != nil && opts.AdditionalData != nil {
		// GCP KMS uses AdditionalAuthenticatedData field
		req.AdditionalAuthenticatedData = opts.AdditionalData
	}

	// Add plaintext CRC32C checksum for data integrity
	req.PlaintextCrc32C = wrapperspb.Int64(int64(crc32c(plaintext)))

	resp, err := e.backend.client.Encrypt(ctx, req)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "GCP KMS encryption failed", Err: err}
	}

	// Verify the response checksum
	if resp.CiphertextCrc32C != nil && resp.CiphertextCrc32C.Value != int64(crc32c(resp.Ciphertext)) {
		return nil, &errs.Message{Msg: "ciphertext checksum mismatch"}
	}

	// GCP KMS returns a single ciphertext blob that includes nonce and tag
	// We store it as-is in Ciphertext field
	return &types.EncryptedData{
		Ciphertext: resp.Ciphertext,
		Nonce:      nil, // GCP KMS manages nonce internally
		Tag:        nil, // GCP KMS manages tag internally
		Algorithm:  string(e.attrs.SymmetricAlgorithm),
	}, nil
}

// Decrypt decrypts ciphertext using GCP KMS symmetric decryption.
// The decryption is performed entirely within GCP KMS infrastructure.
func (e *gcpKMSSymmetricEncrypter) Decrypt(data *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	// See the matching check in Encrypt.
	if opts != nil {
		if err := aead.RequireDefaultTagSize(opts.TagSize, "GCP KMS"); err != nil {
			return nil, err
		}
	}

	e.backend.mu.RLock()
	defer e.backend.mu.RUnlock()

	if e.backend.client == nil {
		return nil, ErrNotInitialized
	}

	ctx := context.Background()

	req := &kmspb.DecryptRequest{
		Name:       e.keyName,
		Ciphertext: data.Ciphertext,
	}

	// Add additional authenticated data if provided
	if opts != nil && opts.AdditionalData != nil {
		req.AdditionalAuthenticatedData = opts.AdditionalData
	}

	// Add ciphertext CRC32C checksum for data integrity
	req.CiphertextCrc32C = wrapperspb.Int64(int64(crc32c(data.Ciphertext)))

	resp, err := e.backend.client.Decrypt(ctx, req)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "GCP KMS decryption failed", Err: err}
	}

	// Verify the response checksum
	if resp.PlaintextCrc32C != nil && resp.PlaintextCrc32C.Value != int64(crc32c(resp.Plaintext)) {
		return nil, &errs.Message{Msg: "plaintext checksum mismatch"}
	}

	return resp.Plaintext, nil
}

// GetTracker returns the AEAD safety tracker for this backend.
// This allows external code to inspect tracking state and configuration.
func (b *Backend) GetTracker() types.AEADSafetyTracker {
	return b.tracker
}

// Verify interface compliance at compile time
var _ types.SymmetricKeyProvider = (*Backend)(nil)
var _ types.SymmetricKeyProviderWithTracking = (*Backend)(nil)
var _ types.SymmetricKey = (*gcpKMSSymmetricKey)(nil)
var _ types.SymmetricEncrypter = (*gcpKMSSymmetricEncrypter)(nil)
