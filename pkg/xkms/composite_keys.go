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
	"crypto/rsa"
	"crypto/x509"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/opaque"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// ========================================================================
// Key Generation Operations
// ========================================================================

// GenerateRSA generates a new RSA key pair with the specified attributes.
// The key size must be specified in attrs.RSAAttributes.KeySize.
//
// Common sizes are 2048, 3072, and 4096 bits.
// The key is stored in the key provider and wrapped in an OpaqueKey for safe use.
func (c *compositeBackend) GenerateRSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, ErrInvalidKeyAttributes
	}

	// compositeBackend.GenerateRSA is the one Backend implementation every
	// caller reaches -- the transport.GenerateKeyRequest service, the
	// REST and gRPC handlers that build their own attributes independently
	// of it, the CA and PIV key-generation helpers -- before a concrete
	// backend (PKCS#11, TPM, software, a cloud KMS) ever sees the request.
	// An explicitly requested modulus below RSAKeySize2048 is refused here
	// so every one of those paths is covered by a single check, not just
	// the ones that happen to run KeyAttributes.Validate first. A caller
	// that named no size at all (RSAAttributes nil, or KeySize zero) is
	// left alone: resolving that to the RSAKeySize2048 default is the
	// concrete backend's job, not this layer's (go-xkms#1204).
	if attrs.RSAAttributes != nil && attrs.RSAAttributes.KeySize != 0 {
		if err := types.ValidateRSAKeySize(attrs.RSAAttributes.KeySize); err != nil {
			return nil, &ErrValidation{Sentinel: ErrInvalidKeyAttributes, Detail: err.Error()}
		}
	}

	// Set algorithm
	attrs.KeyAlgorithm = x509.RSA

	// Generate the key using the key provider
	key, err := c.backend.GenerateKey(ctx, attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "generate RSA key", Err: err}
	}

	// Wrap in OpaqueKey for safe operations
	pub := c.generatedPublicKey(ctx, attrs, key)
	if pub == nil {
		return nil, &ErrPublicKeyExtraction{Algorithm: "RSA"}
	}

	// Wrap in OpaqueKey - pass key provider attributes directly
	opaqueKey, err := opaque.NewOpaqueKey(c, attrs, pub)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "create opaque key", Err: err}
	}
	return opaqueKey, nil
}

// GenerateECDSA generates a new ECDSA key pair with the specified attributes.
// The elliptic curve must be specified in attrs.ECCAttributes.Curve.
//
// Common curves include P-256, P-384, and P-521.
// The key is stored in the key provider and wrapped in an OpaqueKey for safe use.
func (c *compositeBackend) GenerateECDSA(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, ErrInvalidKeyAttributes
	}

	// Set algorithm
	attrs.KeyAlgorithm = x509.ECDSA

	// Generate the key using the key provider
	key, err := c.backend.GenerateKey(ctx, attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "generate ECDSA key", Err: err}
	}

	// Wrap in OpaqueKey for safe operations
	pub := c.generatedPublicKey(ctx, attrs, key)
	if pub == nil {
		return nil, &ErrPublicKeyExtraction{Algorithm: "ECDSA"}
	}

	// Wrap in OpaqueKey - pass key provider attributes directly
	opaqueKey, err := opaque.NewOpaqueKey(c, attrs, pub)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "create opaque key", Err: err}
	}
	return opaqueKey, nil
}

// generatedPublicKey returns the public half of a key the provider has just
// generated or returned from GetKey. The AWS KMS, Azure Key Vault and GCP KMS providers create the
// remote key and return none, so the public key is read back through the
// provider's signer for that key.
func (c *compositeBackend) generatedPublicKey(ctx context.Context, attrs *types.KeyAttributes, key crypto.PrivateKey) crypto.PublicKey {
	if pub := publicKey(key); pub != nil {
		return pub
	}
	if key != nil {
		return nil
	}
	signer, err := c.backend.Signer(ctx, attrs)
	if err != nil || signer == nil {
		return nil
	}
	return signer.Public()
}

// GenerateEd25519 generates a new Ed25519 key pair with the specified attributes.
// Ed25519 keys have a fixed size and do not require additional parameters.
//
// The key is stored in the key provider and wrapped in an OpaqueKey for safe use.
func (c *compositeBackend) GenerateEd25519(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, ErrInvalidKeyAttributes
	}

	// Set algorithm
	attrs.KeyAlgorithm = x509.Ed25519

	// Generate the key using the key provider
	key, err := c.backend.GenerateKey(ctx, attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "generate Ed25519 key", Err: err}
	}

	// Wrap in OpaqueKey for safe operations
	pub := publicKey(key)
	if pub == nil {
		return nil, &ErrPublicKeyExtraction{Algorithm: "Ed25519"}
	}

	// Wrap in OpaqueKey - pass key provider attributes directly
	opaqueKey, err := opaque.NewOpaqueKey(c, attrs, pub)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "create opaque key", Err: err}
	}
	return opaqueKey, nil
}

// ========================================================================
// Key Retrieval and Management Operations
// ========================================================================

// GetKey retrieves an existing private key by its attributes.
// Returns an error if the key does not exist.
//
// The key is wrapped in an OpaqueKey for safe operations.
func (c *compositeBackend) GetKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, ErrInvalidKeyAttributes
	}

	// Get the key from the key provider
	key, err := c.backend.GetKey(ctx, attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "get key", Err: err}
	}

	// Wrap in OpaqueKey for safe operations. A cloud provider returns no
	// key for a key it holds, so its public key is read through the signer.
	pub := c.generatedPublicKey(ctx, attrs, key)
	if pub == nil {
		return nil, &ErrPublicKeyExtraction{Algorithm: "retrieved"}
	}

	// Wrap in OpaqueKey - pass key provider attributes directly
	opaqueKey, err := opaque.NewOpaqueKey(c, attrs, pub)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "create opaque key", Err: err}
	}
	return opaqueKey, nil
}

// Verify at compile time that the composite passes adoption through.
var _ types.KeyAdopter = (*compositeBackend)(nil)

// AdoptKey takes back a key whose metadata record was lost, through the key
// provider when it is a types.KeyAdopter. A key provider that cannot adopt
// keys returns an error matching backend.ErrNotSupported; one with no such
// remote key returns an error matching backend.ErrKeyNotFound.
func (c *compositeBackend) AdoptKey(ctx context.Context, attrs *types.KeyAttributes, expected crypto.PublicKey) error {
	if attrs == nil {
		return ErrInvalidKeyAttributes
	}
	adopter, ok := c.backend.(types.KeyAdopter)
	if !ok {
		return &ErrKeyOperation{Operation: "adopt key", Err: backend.ErrNotSupported}
	}
	if err := adopter.AdoptKey(ctx, attrs, expected); err != nil {
		return &ErrKeyOperation{Operation: "adopt key", Err: err}
	}
	return nil
}

// DeleteKey removes a key identified by its attributes.
// Returns an error if the key does not exist.
func (c *compositeBackend) DeleteKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return ErrInvalidKeyAttributes
	}

	// Delete the key from the key provider
	if err := c.backend.DeleteKey(ctx, attrs); err != nil {
		return &ErrKeyOperation{Operation: "delete key", Err: err}
	}

	return nil
}

// ListKeys returns attributes for all keys managed by this xkms.
// Returns an empty slice if no keys exist.
func (c *compositeBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	// Get keys from key provider
	keys, err := c.backend.ListKeys(ctx)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "list keys", Err: err}
	}

	return keys, nil
}

// RotateKey replaces an existing key with a new one of the same attributes.
//
// An Azure Key Vault, GCP Cloud KMS or AWS KMS provider that reports key
// rotation rotates the key itself (a new key version), and the active key is
// never deleted first: on a cloud vault with soft delete a deleted name stays
// reserved, so deleting then re-creating loses the key (go-xkms#3292). An
// asymmetric AWS KMS key, which AWS cannot rotate on demand, is refused with
// ErrOperationNotSupported and left as it was. Every other provider keeps
// the delete-then-generate path, as before. A
// symmetric key is rotated only on a provider that holds symmetric keys; any
// other is refused before anything changes. A symmetric key the composite
// cannot read back as a SymmetricKey (an Azure oct key in the Keys API) is
// refused before it is rotated, so a rotation is never reported failed after
// the cloud advanced the key.
//
// Returns the key after rotation: the symmetric key, or the asymmetric key
// wrapped in an OpaqueKey.
func (c *compositeBackend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, ErrInvalidKeyAttributes
	}

	var symBackend types.SymmetricKeyProvider
	if attrs.IsSymmetric() {
		sym, ok := c.backend.(types.SymmetricKeyProvider)
		if !ok {
			return nil, ErrSymmetricNotSupported
		}
		symBackend = sym
	}

	// AWS KMS rotates on demand only symmetric keys. An asymmetric AWS KMS
	// key is refused before anything reaches AWS: the delete-then-generate
	// path would schedule the existing key for deletion (go-xkms#3292, real
	// asymmetric rotation is #3410).
	if c.backend.Type() == types.BackendTypeAWSKMS && symBackend == nil {
		return nil, &ErrKeyOperation{Operation: "rotate key", Err: ErrOperationNotSupported}
	}

	if rotatesInPlace(c.backend) {
		if symBackend != nil {
			if _, err := symBackend.GetSymmetricKey(ctx, attrs); err != nil {
				return nil, &ErrKeyOperation{Operation: "rotate key", Err: err}
			}
		}
		if err := c.backend.RotateKey(ctx, attrs); err != nil {
			return nil, &ErrKeyOperation{Operation: "rotate key", Err: err}
		}
		if symBackend != nil {
			key, err := symBackend.GetSymmetricKey(ctx, attrs)
			if err != nil {
				return nil, &ErrKeyOperation{Operation: "get rotated key", Err: err}
			}
			return key, nil
		}
		return c.GetKey(ctx, attrs)
	}

	// Delete the old key
	if err := c.DeleteKey(ctx, attrs); err != nil {
		return nil, &ErrKeyOperation{Operation: "delete old key during rotation", Err: err}
	}

	if symBackend != nil {
		key, err := symBackend.GenerateSymmetricKey(ctx, attrs)
		if err != nil {
			return nil, err
		}
		return key, nil
	}

	// Generate a new key based on the algorithm
	switch attrs.KeyAlgorithm {
	case x509.RSA:
		return c.GenerateRSA(ctx, attrs)
	case x509.ECDSA:
		return c.GenerateECDSA(ctx, attrs)
	case x509.Ed25519:
		return c.GenerateEd25519(ctx, attrs)
	default:
		return nil, ErrUnsupportedKeyAlgorithm
	}
}

// rotatesInPlace reports whether RotateKey asks the provider to rotate the
// key itself: only the Azure Key Vault, GCP Cloud KMS and AWS KMS providers,
// which keep the key's name across versions (go-xkms#3292; RotateKey refuses
// an asymmetric AWS KMS key before it gets here). Any other provider, even
// one that reports key rotation, keeps the composite's delete-then-generate
// path.
func rotatesInPlace(p types.KeyProvider) bool {
	switch p.Type() {
	case types.BackendTypeAzureKV, types.BackendTypeGCPKMS, types.BackendTypeAWSKMS:
		return p.Capabilities().SupportsKeyRotation()
	default:
		return false
	}
}

// ========================================================================
// Helper Functions
// ========================================================================

// publicKey extracts the public key from a private key. A provider that keeps
// the private key to itself may return the bare public key in its place, as
// Vault does; that is its own public half.
func publicKey(priv crypto.PrivateKey) crypto.PublicKey {
	switch pub := priv.(type) {
	case nil:
		return nil
	case *rsa.PublicKey, *ecdsa.PublicKey, ed25519.PublicKey:
		return pub
	}

	type publicKeyer interface {
		Public() crypto.PublicKey
	}

	if pk, ok := priv.(publicKeyer); ok {
		return pk.Public()
	}

	return nil
}
