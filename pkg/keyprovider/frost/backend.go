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

//go:build frost

package frost

import (
	"context"
	"crypto"
	"errors"
	"fmt"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// FrostBackend implements the types.KeyProvider interface for FROST threshold signatures.
// It provides RFC 9591 compliant FROST operations with pluggable secret storage.
type FrostBackend struct {
	config       *Config
	keystore     *KeyStore
	nonceTracker *NonceTracker
	keyGenerator KeyGenerator
	closed       bool
	mu           sync.RWMutex
}

// NewBackend creates a new FROST backend with the given configuration.
func NewBackend(config *Config) (*FrostBackend, error) {
	// Set defaults
	config.SetDefaults()

	// Validate configuration
	if err := config.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "invalid frost config", Err: err}
	}

	keystore, err := NewKeyStore(config.DAOs, config.SecretBackend, config.SecretSealKeyAttributes)
	if err != nil {
		return nil, err
	}

	nonceTracker, err := NewNonceTracker(config.DAOs)
	if err != nil {
		return nil, err
	}

	return &FrostBackend{
		config:       config,
		keystore:     keystore,
		nonceTracker: nonceTracker,
		keyGenerator: config.GetKeyGenerator(),
	}, nil
}

// Type returns the backend type identifier.
func (b *FrostBackend) Type() types.BackendType {
	return types.BackendTypeFrost
}

// Capabilities returns what features this backend supports.
func (b *FrostBackend) Capabilities() types.Capabilities {
	// Check if secret backend is hardware-backed
	hardwareBacked := false
	if b.config.SecretBackend != nil {
		caps := b.config.SecretBackend.Capabilities()
		hardwareBacked = caps.HardwareBacked
	}

	return types.Capabilities{
		Keys:                true,
		HardwareBacked:      hardwareBacked,
		Signing:             true,
		Decryption:          false, // FROST is signing-only (RFC 9591)
		KeyRotation:         true,
		SymmetricEncryption: false,
		Sealing:             false,
		Import:              true,
		Export:              false, // Secret shares should not be exported
		KeyAgreement:        false,
		ECIES:               false,
		// A FROST key is a threshold key whose ciphersuite comes from
		// FrostAttributes, not a single-party key algorithm.
		KeyAlgorithms: types.KeyAlgorithms{},
	}
}

// GenerateKey generates a new FROST key with the given attributes.
func (b *FrostBackend) GenerateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return nil, ErrBackendClosed
	}
	b.mu.RUnlock()

	// Validate attributes
	if err := attrs.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "invalid attributes", Err: err}
	}

	// Get or create FROST attributes
	frostAttrs := attrs.FrostAttributes
	if frostAttrs == nil {
		frostAttrs = &types.FrostAttributes{
			Threshold:     b.config.DefaultThreshold,
			Total:         b.config.DefaultTotal,
			Algorithm:     b.config.Algorithm,
			Participants:  b.config.Participants,
			ParticipantID: b.config.ParticipantID,
		}
		attrs.FrostAttributes = frostAttrs
	}

	// Set defaults from config if not specified
	if frostAttrs.Threshold == 0 {
		frostAttrs.Threshold = b.config.DefaultThreshold
	}
	if frostAttrs.Total == 0 {
		frostAttrs.Total = b.config.DefaultTotal
	}
	if frostAttrs.Algorithm == "" {
		frostAttrs.Algorithm = b.config.Algorithm
	}
	if len(frostAttrs.Participants) == 0 && len(b.config.Participants) > 0 {
		frostAttrs.Participants = b.config.Participants
	}
	if frostAttrs.ParticipantID == 0 {
		frostAttrs.ParticipantID = b.config.ParticipantID
	}

	// Validate FROST attributes
	if err := frostAttrs.Validate(); err != nil {
		return nil, &errs.Wrapped{Msg: "invalid frost attributes", Err: err}
	}

	keyID, err := storageKeyIDOf(attrs)
	if err != nil {
		return nil, err
	}

	// Check if key already exists
	exists, err := b.keystore.KeyExists(ctx, keyID)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "failed to check key existence", Err: err}
	}
	if exists {
		return nil, ErrKeyAlreadyExists
	}

	// Generate key packages
	genConfig := FrostConfig{
		Threshold:     frostAttrs.Threshold,
		Total:         frostAttrs.Total,
		Algorithm:     frostAttrs.Algorithm,
		Participants:  frostAttrs.Participants,
		ParticipantID: frostAttrs.ParticipantID,
	}

	packages, _, err := b.keyGenerator.Generate(genConfig)
	if err != nil {
		return nil, &errs.Wrapped{Msg: "key generation failed", Err: err}
	}

	// Get the package for this participant
	participantID := frostAttrs.ParticipantID
	if participantID == 0 {
		participantID = 1 // Default to first participant
	}
	if participantID > uint32(len(packages)) {
		return nil, &errs.Message{Msg: fmt.Sprintf("invalid participant ID: %d", participantID)}
	}

	pkg := packages[participantID-1]

	// Create metadata
	metadata := &KeyMetadata{
		KeyID:             attrs.CN,
		TenantID:          attrs.TenantID,
		Algorithm:         frostAttrs.Algorithm,
		Threshold:         frostAttrs.Threshold,
		Total:             frostAttrs.Total,
		ParticipantID:     participantID,
		Participants:      frostAttrs.Participants,
		CreatedAt:         time.Now().Unix(),
		SecretBackendType: b.config.SecretBackend.Type(),
	}

	// Store key package
	if err := b.keystore.StoreKeyPackage(ctx, keyID, pkg, metadata); err != nil {
		return nil, &errs.Wrapped{Msg: "failed to store key package", Err: err}
	}

	// Update attributes with group public key
	frostAttrs.GroupPublicKey = pkg.GroupPublicKey

	// Return a handle to the key (not the actual private key)
	return &FrostKeyHandle{
		KeyID:          attrs.CN,
		ParticipantID:  participantID,
		GroupPublicKey: pkg.GroupPublicKey,
		Algorithm:      frostAttrs.Algorithm,
	}, nil
}

// GetKey retrieves an existing FROST key by its attributes.
func (b *FrostBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return nil, ErrBackendClosed
	}
	b.mu.RUnlock()

	keyID, err := storageKeyIDOf(attrs)
	if err != nil {
		return nil, err
	}

	// Get participant ID from attributes or config
	participantID := uint32(0)
	if attrs.FrostAttributes != nil {
		participantID = attrs.FrostAttributes.ParticipantID
	}
	if participantID == 0 {
		participantID = b.config.ParticipantID
	}
	if participantID == 0 {
		participantID = 1 // Default to first participant
	}

	// Load key package
	pkg, metadata, err := b.keystore.LoadKeyPackage(ctx, keyID, participantID)
	if err != nil {
		return nil, err
	}

	// Return a handle to the key
	return &FrostKeyHandle{
		KeyID:          attrs.CN,
		ParticipantID:  metadata.ParticipantID,
		GroupPublicKey: pkg.GroupPublicKey,
		Algorithm:      pkg.Algorithm,
	}, nil
}

// DeleteKey removes a FROST key identified by its attributes.
func (b *FrostBackend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return ErrBackendClosed
	}
	b.mu.RUnlock()

	keyID, err := storageKeyIDOf(attrs)
	if err != nil {
		return err
	}

	// Delete nonce claims for this key
	var nonceErr error
	if b.config.EnableNonceTracking {
		nonceErr = b.nonceTracker.DeleteKeyNonces(ctx, keyID)
	}

	// Delete key package
	return errors.Join(nonceErr, b.keystore.DeleteKey(ctx, keyID))
}

// ListKeys returns attributes for all FROST keys managed by this backend.
func (b *FrostBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return nil, ErrBackendClosed
	}
	b.mu.RUnlock()

	metadataList, err := b.keystore.ListKeysWithMetadata(ctx)
	if err != nil {
		return nil, err
	}

	var result []*types.KeyAttributes
	for _, metadata := range metadataList {
		attrs := &types.KeyAttributes{
			CN:        metadata.KeyID,
			TenantID:  metadata.TenantID,
			StoreType: types.StoreFrost,
			FrostAttributes: &types.FrostAttributes{
				Threshold:     metadata.Threshold,
				Total:         metadata.Total,
				Algorithm:     metadata.Algorithm,
				Participants:  metadata.Participants,
				ParticipantID: metadata.ParticipantID,
			},
		}
		result = append(result, attrs)
	}

	return result, nil
}

// Signer returns a crypto.Signer for the key identified by attrs. It
// succeeds only for a single-participant (threshold 1) key; a key whose
// threshold requires coordinating more than one participant returns
// *ThresholdSigningNotSupportedError, since a crypto.Signer cannot run a
// multi-party protocol. Use GenerateNonces, SignRound, and Aggregate for
// distributed signing.
func (b *FrostBackend) Signer(ctx context.Context, attrs *types.KeyAttributes) (crypto.Signer, error) {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return nil, ErrBackendClosed
	}
	b.mu.RUnlock()

	keyID, err := storageKeyIDOf(attrs)
	if err != nil {
		return nil, err
	}

	// Get participant ID
	participantID := uint32(0)
	if attrs.FrostAttributes != nil {
		participantID = attrs.FrostAttributes.ParticipantID
	}
	if participantID == 0 {
		participantID = b.config.ParticipantID
	}
	if participantID == 0 {
		participantID = 1
	}

	// Load key package
	pkg, _, err := b.keystore.LoadKeyPackage(ctx, keyID, participantID)
	if err != nil {
		return nil, err
	}

	// A crypto.Signer performs one synchronous Sign call and cannot
	// coordinate a multi-party FROST signing round, so a key that
	// requires more than one participant is refused here instead of
	// failing later inside Sign. Callers must use GenerateNonces,
	// SignRound, and Aggregate directly for distributed signing.
	if pkg.MinSigners > 1 {
		return nil, &ThresholdSigningNotSupportedError{KeyID: keyID, Threshold: pkg.MinSigners}
	}

	return &FrostSigner{
		backend:    b,
		keyID:      keyID,
		keyPackage: pkg,
	}, nil
}

// Decrypter returns a crypto.Decrypter for the key identified by attrs.
// FROST does not support decryption (it's signing-only per RFC 9591).
func (b *FrostBackend) Decrypter(ctx context.Context, attrs *types.KeyAttributes) (crypto.Decrypter, error) {
	return nil, ErrDecryptionNotSupported
}

// checkParticipantID refuses a participant ID outside 1..total. The error
// matches both ErrInvalidAttributes and ErrInvalidParticipant.
func checkParticipantID(participantID uint32, total int) error {
	if participantID < 1 || int64(participantID) > int64(total) {
		return &errs.Joined{
			Lead:  ErrInvalidAttributes,
			Cause: &errs.Detail{Err: ErrInvalidParticipant, Detail: fmt.Sprintf("ID %d is not in 1..%d", participantID, total)},
		}
	}
	return nil
}

// RotateKey rotates a FROST key by generating new key shares.
// This preserves the key ID but generates new key material. The new key is
// generated and sealed before the stored one is touched, and a failure while
// it is saved puts the old key back, so a failed rotation keeps the old key.
func (b *FrostBackend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) error {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return ErrBackendClosed
	}
	b.mu.RUnlock()

	keyID, err := storageKeyIDOf(attrs)
	if err != nil {
		return err
	}

	// Load existing metadata
	_, metadata, err := b.keystore.LoadPublicKeyPackage(ctx, keyID)
	if err != nil {
		return err
	}

	// Generate new key with same parameters
	genConfig := FrostConfig{
		Threshold:     metadata.Threshold,
		Total:         metadata.Total,
		Algorithm:     metadata.Algorithm,
		Participants:  metadata.Participants,
		ParticipantID: metadata.ParticipantID,
	}
	if err := genConfig.Validate(); err != nil {
		return &errs.Wrapped{Msg: "key cannot be rotated", Err: err}
	}
	if err := checkParticipantID(metadata.ParticipantID, metadata.Total); err != nil {
		return &errs.Wrapped{Msg: "key cannot be rotated", Err: err}
	}

	packages, _, err := b.keyGenerator.Generate(genConfig)
	if err != nil {
		return &errs.Wrapped{Msg: "key generation failed", Err: err}
	}

	// A custom generator may return fewer packages than participants
	if err := checkParticipantID(metadata.ParticipantID, len(packages)); err != nil {
		return &errs.Wrapped{Msg: "key generation returned no package for this participant", Err: err}
	}
	pkg := packages[metadata.ParticipantID-1]

	// Update metadata timestamp
	newMetadata := &KeyMetadata{
		KeyID:             metadata.KeyID,
		TenantID:          metadata.TenantID,
		Algorithm:         metadata.Algorithm,
		Threshold:         metadata.Threshold,
		Total:             metadata.Total,
		ParticipantID:     metadata.ParticipantID,
		Participants:      metadata.Participants,
		CreatedAt:         time.Now().Unix(),
		SecretBackendType: b.config.SecretBackend.Type(),
	}

	// Replace the stored key only now that the new one is ready
	if err := b.keystore.replaceKeyPackage(ctx, keyID, pkg, newMetadata); err != nil {
		return &errs.Wrapped{Msg: "failed to store rotated key", Err: err}
	}

	return nil
}

// PublicKeyPackage returns the public half of the key attrs names -- its
// group public key and verification shares -- together with its stored
// metadata. It never unseals the secret share, so describing a key costs a
// storage read rather than a round trip to the secret backend.
func (b *FrostBackend) PublicKeyPackage(ctx context.Context, attrs *types.KeyAttributes) (*PublicKeyPackage, *KeyMetadata, error) {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return nil, nil, ErrBackendClosed
	}
	b.mu.RUnlock()

	keyID, err := storageKeyIDOf(attrs)
	if err != nil {
		return nil, nil, err
	}
	return b.keystore.LoadPublicKeyPackage(ctx, keyID)
}

// ImportKeyPackage stores an externally generated participant key package --
// typically one a trusted dealer produced -- as the key attrs names,
// replacing any key package already stored under that name. attrs.CN names
// the key and attrs.TenantID the tenant that owns it, so an import can only
// ever write inside its own tenant; attrs.FrostAttributes, when set,
// contributes the participant names. The threshold, participant count,
// participant ID and ciphersuite are taken from pkg itself; a participant ID
// outside 1..MaxSigners is refused with ErrInvalidParticipant before anything
// is stored.
func (b *FrostBackend) ImportKeyPackage(ctx context.Context, attrs *types.KeyAttributes, pkg *KeyPackage) error {
	b.mu.RLock()
	if b.closed {
		b.mu.RUnlock()
		return ErrBackendClosed
	}
	b.mu.RUnlock()

	keyID, err := storageKeyIDOf(attrs)
	if err != nil {
		return err
	}
	if pkg == nil || pkg.SecretShare == nil {
		return ErrInvalidAttributes
	}
	if err := checkParticipantID(pkg.ParticipantID, int(pkg.MaxSigners)); err != nil {
		return err
	}

	var participants []string
	if attrs.FrostAttributes != nil {
		participants = attrs.FrostAttributes.Participants
	}

	metadata := &KeyMetadata{
		KeyID:             attrs.CN,
		TenantID:          attrs.TenantID,
		Algorithm:         pkg.Algorithm,
		Threshold:         int(pkg.MinSigners),
		Total:             int(pkg.MaxSigners),
		ParticipantID:     pkg.ParticipantID,
		Participants:      participants,
		CreatedAt:         time.Now().Unix(),
		SecretBackendType: b.config.SecretBackend.Type(),
	}
	return b.keystore.StoreKeyPackage(ctx, keyID, pkg, metadata)
}

// Close releases resources held by the backend.
func (b *FrostBackend) Close() error {
	b.mu.Lock()
	defer b.mu.Unlock()

	if b.closed {
		return nil
	}

	b.closed = true

	return nil
}

// FrostKeyHandle is a handle to a FROST key (not the actual private key).
// KeyID is the key's common name, not its storage key ID.
type FrostKeyHandle struct {
	KeyID          string
	ParticipantID  uint32
	GroupPublicKey []byte
	Algorithm      types.FrostAlgorithm
}

// Public returns the group public key.
func (h *FrostKeyHandle) Public() crypto.PublicKey {
	return h.GroupPublicKey
}

// KeyStore returns the keystore for direct access (used by gRPC service for import)
func (b *FrostBackend) KeyStore() *KeyStore {
	return b.keystore
}
