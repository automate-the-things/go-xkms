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

//go:build awskms

package awskms

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/kms"
	awstypes "github.com/aws/aws-sdk-go-v2/service/kms/types"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// awsKMSSymmetricKey implements types.SymmetricKey for AWS KMS symmetric keys.
// Since the actual key material never leaves AWS KMS, this implementation
// stores the KMS key ID/ARN as a reference.
type awsKMSSymmetricKey struct {
	algorithm string
	keySize   int
	keyID     string // AWS KMS key ID or ARN
}

// Algorithm returns the symmetric algorithm identifier.
func (k *awsKMSSymmetricKey) Algorithm() string {
	return k.algorithm
}

// KeySize returns the key size in bits.
func (k *awsKMSSymmetricKey) KeySize() int {
	return k.keySize
}

// Raw returns an error because AWS KMS keys cannot expose raw key material.
// The key material stays in AWS KMS and can only be used through KMS operations.
func (k *awsKMSSymmetricKey) Raw() ([]byte, error) {
	return nil, &errs.Wrapped{Msg: "AWS KMS symmetric keys do not expose raw key material", Err: backend.ErrNotSupported}
}

// awsKMSSymmetricEncrypter implements types.SymmetricEncrypter using AWS KMS.
type awsKMSSymmetricEncrypter struct {
	backend *Backend
	keyID   string
	attrs   *types.KeyAttributes
}

// GenerateSymmetricKey generates a new symmetric key in AWS KMS.
// AWS KMS only supports AES-256 symmetric keys (SYMMETRIC_DEFAULT).
func (b *Backend) GenerateSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}
	if attrs != nil {
		// Lock the tenant-bound ID; invalid attributes are refused below.
		lockID := attrs.CN
		r, refErr := newKeyRef(attrs)
		if refErr == nil {
			lockID = r.id()
		}
		lease, err := b.lockLifecycle(ctx, lockID)
		if err != nil {
			return nil, err
		}
		defer func() { _ = lease.Unlock(ctx) }()
		// A key created before tenant binding and assigned to this tenant
		// is checked below: hold its bare-CN lock too (scoped ID first,
		// as Delete and CreateKey take them).
		if legacy, ok := b.legacyRef(r); refErr == nil && ok {
			legacyLease, err := b.lockLifecycle(ctx, legacy.id())
			if err != nil {
				return nil, err
			}
			defer func() { _ = legacyLease.Unlock(ctx) }()
		}
	}

	if err := attrs.Validate(); err != nil {
		return nil, &errs.Joined{Lead: backend.ErrInvalidAttributes, Cause: err}
	}

	if !attrs.IsSymmetric() {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("attributes specify asymmetric algorithm: %s", attrs.KeyAlgorithm)}
	}

	// AWS KMS only supports 256-bit symmetric keys (AES-256-GCM)
	if attrs.SymmetricAlgorithm.KeySize() != 256 {
		return nil, &errs.Detail{Err: backend.ErrNotSupported, Detail: fmt.Sprintf("AWS KMS only supports AES-256 symmetric keys, got: %d bits", attrs.SymmetricAlgorithm.KeySize())}
	}

	// Bind the key to its tenant: the CN is unique within the tenant only.
	ref, err := newKeyRef(attrs)
	if err != nil {
		return nil, err
	}

	// Check if key already exists in the tenant, including a key created
	// before tenant binding that Config.LegacyTenantKeys assigns to it,
	// which must not be hidden behind a new one.
	_, _, _, exists, err := b.readRecord(ctx, ref)
	if err != nil {
		return nil, err
	}
	if exists {
		return nil, &errs.Detail{Err: backend.ErrKeyAlreadyExists, Detail: ref.String()}
	}

	// Create the KMS key with SYMMETRIC_DEFAULT spec (AES-256-GCM)
	input := &kms.CreateKeyInput{
		KeySpec:  awstypes.KeySpecSymmetricDefault, // AES-256-GCM
		KeyUsage: awstypes.KeyUsageTypeEncryptDecrypt,
		Description: aws.String(fmt.Sprintf("Symmetric encryption key for %s (%s)",
			ref, attrs.KeyType)),
		Tags: append(ref.tags(), []awstypes.Tag{
			{
				TagKey:   aws.String("KeyType"),
				TagValue: aws.String(string(attrs.KeyType)),
			},
			{
				TagKey:   aws.String("Algorithm"),
				TagValue: aws.String(string(attrs.SymmetricAlgorithm)),
			},
		}...),
	}

	output, err := b.client.CreateKey(ctx, input)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to create symmetric key in AWS KMS", Err: err}
	}

	if output == nil || output.KeyMetadata == nil || output.KeyMetadata.KeyId == nil {
		return nil, &errs.Detail{Err: ErrMalformedResponse, Detail: "CreateKey returned no key metadata"}
	}
	keyID := aws.ToString(output.KeyMetadata.KeyId)

	// Create an alias for easier reference
	aliasName := ref.alias()
	if _, err := b.client.CreateAlias(ctx, &kms.CreateAliasInput{
		AliasName:   aws.String(aliasName),
		TargetKeyId: aws.String(keyID),
	}); err != nil {
		// Log warning but continue - alias is optional for key functionality
		// Alias might already exist or there may be permission issues
		fmt.Printf("warning: failed to create alias %s for key %s: %v\n", aliasName, keyID, err)
	}

	// Store metadata mapping CN -> KMS key information. key_type uses
	// KeyType.String() (not the Go string() conversion of the underlying
	// uint8, which produced an unprintable rune) so ListKeys can parse it
	// back with types.ParseKeyType (go-xkms#705).
	metadata := map[string]interface{}{
		"key_id":    keyID,
		"alias":     aliasName,
		"key_spec":  string(awstypes.KeySpecSymmetricDefault),
		"key_usage": string(awstypes.KeyUsageTypeEncryptDecrypt),
		"algorithm": string(attrs.SymmetricAlgorithm),
		"cn":        attrs.CN,
		"key_type":  attrs.KeyType.String(),

		tenantBoundField: true,
	}
	if ref.tenant != "" {
		metadata["tenant_id"] = ref.tenant
	}

	metadataBytes, err := json.Marshal(metadata)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to marshal metadata", Err: err}
	}

	if err := storage.SaveKey(ctx, b.config.KeyStorage, ref.id(), metadataBytes); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to store metadata", Err: err}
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

	// Return a reference key (actual key material stays in AWS KMS)
	return &awsKMSSymmetricKey{
		algorithm: string(attrs.SymmetricAlgorithm),
		keySize:   256, // AWS KMS symmetric keys are always 256-bit
		keyID:     keyID,
	}, nil
}

// GetSymmetricKey retrieves an existing symmetric key by its attributes.
func (b *Backend) GetSymmetricKey(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricKey, error) {
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	if err := attrs.Validate(); err != nil {
		return nil, &errs.Joined{Lead: backend.ErrInvalidAttributes, Cause: err}
	}

	if !attrs.IsSymmetric() {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("attributes specify asymmetric algorithm: %s", attrs.KeyAlgorithm)}
	}

	// Check if metadata exists. Only a genuine storage.ErrNotFound is
	// reported as ErrKeyNotFound; any other failure from the metadata store
	// must not be conflated with "no key yet" (go-xkms#1119) -- callers such
	// as seal.EnsureSealKey rely on that distinction to decide whether
	// generating a replacement key is safe.
	ref, err := newKeyRef(attrs)
	if err != nil {
		return nil, err
	}
	_, _, metadata, found, err := b.readRecord(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !found {
		return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: ref.String()}
	}

	keyID, ok := metadata["key_id"].(string)
	if !ok {
		return nil, &errs.Message{Msg: "invalid metadata: missing key_id"}
	}

	// Verify key exists in KMS. Only a genuine NotFoundException -- KMS's
	// signal that the key ID/ARN names no key it has ever heard of -- is
	// reported as ErrKeyNotFound. Any other failure (throttling, a network
	// fault, an IAM/authorization denial) must not be conflated with "no
	// key yet": getOrGenerateCAKey relies on that distinction to decide
	// whether generating a replacement key is safe.
	_, err = b.client.DescribeKey(ctx, &kms.DescribeKeyInput{
		KeyId: aws.String(keyID),
	})
	if err != nil {
		var notFound *awstypes.NotFoundException
		if errors.As(err, &notFound) {
			return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: fmt.Sprintf("failed to describe key: %v", err)}
		}
		return nil, &errs.Detail{Err: ErrKeyRetrievalFailed, Detail: fmt.Sprintf("failed to describe key: %v", err)}
	}

	return &awsKMSSymmetricKey{
		algorithm: string(attrs.SymmetricAlgorithm),
		keySize:   256, // AWS KMS symmetric keys are always 256-bit
		keyID:     keyID,
	}, nil
}

// SymmetricEncrypter returns a SymmetricEncrypter for the key identified by attrs.
func (b *Backend) SymmetricEncrypter(ctx context.Context, attrs *types.KeyAttributes) (types.SymmetricEncrypter, error) {
	if err := b.initClient(ctx); err != nil {
		return nil, err
	}

	if err := attrs.Validate(); err != nil {
		return nil, &errs.Joined{Lead: backend.ErrInvalidAttributes, Cause: err}
	}

	if !attrs.IsSymmetric() {
		return nil, &errs.Detail{Err: backend.ErrInvalidKeyType, Detail: fmt.Sprintf("attributes specify asymmetric algorithm: %s", attrs.KeyAlgorithm)}
	}

	// Get the key ID
	keyID, err := b.getKeyID(ctx, attrs)
	if err != nil {
		return nil, err
	}

	// Verify key exists in its tenant
	ref, err := newKeyRef(attrs)
	if err != nil {
		return nil, err
	}
	_, _, _, exists, err := b.readRecord(ctx, ref)
	if err != nil {
		return nil, err
	}
	if !exists {
		return nil, &errs.Detail{Err: backend.ErrKeyNotFound, Detail: ref.String()}
	}

	return &awsKMSSymmetricEncrypter{
		backend: b,
		keyID:   keyID,
		attrs:   attrs,
	}, nil
}

// Encrypt encrypts plaintext using AWS KMS Encrypt API.
// AWS KMS handles nonce generation and authentication automatically.
// Additional authenticated data (AAD) is supported via EncryptionContext.
//
// AEAD Safety Tracking:
//  1. Checks bytes limit before encryption (prevents exceeding NIST limits)
//  2. AWS KMS manages nonce generation internally (no client-side nonce tracking needed)
//  3. Performs encryption in AWS KMS
//
// Note: Nonce reuse tracking is not applicable since AWS KMS manages nonces server-side.
// Only bytes encrypted tracking is performed to enforce NIST cryptographic limits.
func (e *awsKMSSymmetricEncrypter) Encrypt(plaintext []byte, opts *types.EncryptOptions) (*types.EncryptedData, error) {
	// AWS KMS returns an opaque ciphertext blob and never exposes the
	// authentication tag, so the tag length is not this backend's to choose.
	if opts != nil {
		if err := aead.RequireDefaultTagSize(opts.TagSize, "AWS KMS"); err != nil {
			return nil, err
		}
		// AWS KMS's Encrypt API manages nonce generation server-side and
		// exposes no parameter to override it. A caller-supplied nonce used
		// to be accepted here and silently dropped, which let a caller
		// believe its own nonce discipline governed this encryption when AWS
		// KMS's did instead. Refused outright rather than ignored.
		if opts.Nonce != nil {
			return nil, backend.ErrCallerNonceNotSupported
		}
	}

	ctx := context.Background()
	if err := e.backend.initClient(ctx); err != nil {
		return nil, err
	}

	// Get key ID for tracking
	keyID := e.attrs.ID()

	// STEP 1: Check bytes limit before encryption
	if e.backend.tracker != nil {
		if err := e.backend.tracker.IncrementBytes(keyID, int64(len(plaintext))); err != nil {
			return nil, &errs.Affix{Prefix: "AEAD safety check failed: ", Err: err, Suffix: " (consider rotating this key)"}
		}
	}

	input := &kms.EncryptInput{
		KeyId:     aws.String(e.keyID),
		Plaintext: plaintext,
	}

	// AWS KMS supports additional authenticated data via EncryptionContext
	// EncryptionContext is a key-value map, so we encode AAD as a single entry
	if opts != nil && opts.AdditionalData != nil {
		// Convert AAD bytes to a string for EncryptionContext
		// Use a well-known key name
		input.EncryptionContext = map[string]string{
			"aad": string(opts.AdditionalData),
		}
	}

	output, err := e.backend.client.Encrypt(ctx, input)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "AWS KMS encryption failed", Err: err}
	}

	// AWS KMS returns an opaque ciphertext blob that includes everything
	// (ciphertext, nonce, tag, algorithm info). We store it as-is.
	return &types.EncryptedData{
		Ciphertext: output.CiphertextBlob,
		Algorithm:  string(e.attrs.SymmetricAlgorithm),
		// AWS KMS handles nonce and tag internally, no need to expose them
		Nonce: nil,
		Tag:   nil,
	}, nil
}

// Decrypt decrypts ciphertext using AWS KMS Decrypt API.
// AWS KMS automatically verifies authentication before decrypting.
// Additional authenticated data (AAD) must match what was provided during encryption.
func (e *awsKMSSymmetricEncrypter) Decrypt(data *types.EncryptedData, opts *types.DecryptOptions) ([]byte, error) {
	// See the matching check in Encrypt.
	if opts != nil {
		if err := aead.RequireDefaultTagSize(opts.TagSize, "AWS KMS"); err != nil {
			return nil, err
		}
	}

	ctx := context.Background()
	if err := e.backend.initClient(ctx); err != nil {
		return nil, err
	}

	input := &kms.DecryptInput{
		KeyId:          aws.String(e.keyID),
		CiphertextBlob: data.Ciphertext,
	}

	// If AAD was used during encryption, it must be provided during decryption
	if opts != nil && opts.AdditionalData != nil {
		input.EncryptionContext = map[string]string{
			"aad": string(opts.AdditionalData),
		}
	}

	output, err := e.backend.client.Decrypt(ctx, input)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "AWS KMS decryption failed (authentication or key error)", Err: err}
	}

	return output.Plaintext, nil
}

// GetTracker returns the AEAD safety tracker for this backend.
// This allows external code to inspect tracking state and configuration.
func (b *Backend) GetTracker() types.AEADSafetyTracker {
	return b.tracker
}

// Verify interface compliance at compile time
var _ types.SymmetricKeyProvider = (*Backend)(nil)
var _ types.SymmetricKeyProviderWithTracking = (*Backend)(nil)
var _ types.SymmetricKey = (*awsKMSSymmetricKey)(nil)
var _ types.SymmetricEncrypter = (*awsKMSSymmetricEncrypter)(nil)
