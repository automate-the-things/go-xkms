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
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"errors"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/opaque"
	"github.com/jeremyhahn/go-xkms/pkg/pivcert"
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
// generated or returned from GetKey. The Vault provider returns the public key
// itself (see publicKey). The AWS KMS, Azure Key Vault and GCP KMS providers
// create the remote key and return none, so the public key is read back
// through the provider's signer for that key.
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
func (c *compositeBackend) AdoptKey(ctx context.Context, attrs *types.KeyAttributes) error {
	if attrs == nil {
		return ErrInvalidKeyAttributes
	}
	adopter, ok := c.backend.(types.KeyAdopter)
	if !ok {
		return &ErrKeyOperation{Operation: "adopt key", Err: backend.ErrNotSupported}
	}
	if err := adopter.AdoptKey(ctx, attrs); err != nil {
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
// Returns an empty slice if no keys exist. A key provider that could not read
// every key may return the ones it read beside its error; both are passed on.
func (c *compositeBackend) ListKeys(ctx context.Context) ([]*types.KeyAttributes, error) {
	// Get keys from key provider
	keys, err := c.backend.ListKeys(ctx)
	if err != nil {
		return keys, &ErrKeyOperation{Operation: "list keys", Err: err}
	}

	return keys, nil
}

// RotateKey replaces an existing key with a newly generated key that has the
// same attributes.
//
// Whatever can be refused is refused while the old key is still there: a key
// kind the provider cannot generate or delete, an unsupported algorithm, and a
// key bound to a PIV slot. Then one of three ways is taken:
//
//   - A provider whose own rotation keeps the old key when it fails (see
//     rotatesInPlace) rotates the key itself.
//   - Where generating under a name that exists adds a version (see
//     generatesNewVersion), the new key is generated directly over the old
//     one. No key is deleted and there is no temporary one.
//   - For every other key, one with the same attributes is first generated
//     under a temporary name and removed again. Only when that worked is the
//     old key deleted and the new one generated under its name.
//
// The last step of the third way is not atomic: those providers can neither
// rename a key nor generate over an existing one. The old key is lost if the
// provider fails, or the process ends, between the delete and the generate
// that follows it.
//
// Returns the newly generated key wrapped in an OpaqueKey, or the provider's
// types.SymmetricKey for a symmetric key. An OpaqueKey taken before the
// rotation still shows the old public key and no longer signs.
func (c *compositeBackend) RotateKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs == nil {
		return nil, ErrInvalidKeyAttributes
	}
	if err := c.checkRotation(attrs); err != nil {
		return nil, err
	}
	if rotatesInPlace(c.backend.Type(), attrs.IsSymmetric()) {
		return c.rotateInPlace(ctx, attrs)
	}
	if generatesNewVersion(c.backend.Type(), attrs.IsSymmetric()) {
		// Generating would also create a key, so a name this keystore does
		// not hold is refused here.
		if _, err := c.storedKey(ctx, attrs); err != nil {
			return nil, err
		}
		return c.generateForRotation(ctx, attrs)
	}

	if err := c.proveGeneration(ctx, attrs); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}

	// From the delete on, the caller's cancellation or deadline must not
	// stop the rotation: between the delete and the generate there is no key.
	ctx = context.WithoutCancel(ctx)
	if err := c.DeleteKey(ctx, attrs); err != nil {
		return nil, &ErrKeyOperation{Operation: "delete old key during rotation", Err: err}
	}
	return c.generateForRotation(ctx, attrs)
}

// checkRotation reports why the key attrs names cannot be rotated, as far as
// that can be known without asking the provider to do anything.
func (c *compositeBackend) checkRotation(attrs *types.KeyAttributes) error {
	if attrs.IsSymmetric() {
		if _, ok := c.backend.(types.SymmetricKeyProvider); !ok {
			return ErrSymmetricNotSupported
		}
		// Processes can share a PKCS#11 token, and nothing locks it between
		// them. The token cannot hold a rotation together against another
		// process, which could lose the key it has just put into service.
		if c.backend.Type() == types.BackendTypePKCS11 {
			return &ErrKeyOperation{Operation: "rotate symmetric key", KeyID: attrs.CN, Err: backend.ErrOperationNotSupported}
		}
	} else {
		switch attrs.KeyAlgorithm {
		case x509.RSA, x509.ECDSA, x509.Ed25519:
		default:
			return ErrUnsupportedKeyAlgorithm
		}
	}

	// On a PIV token a key's place is its slot, whatever its name. A key
	// under a temporary name would land on the old key. Such a token has a
	// slot model even when its slots could not be read.
	if token, ok := c.backend.(interface{ SlotModel() pivcert.SlotModel }); ok && token.SlotModel() != nil {
		return &ErrKeyOperation{Operation: "rotate key in a PIV slot", KeyID: attrs.CN, Err: backend.ErrOperationNotSupported}
	}
	return nil
}

// rotatesInPlace reports whether the provider's own RotateKey makes a new
// version of the key under its name and leaves the old one alone when it
// fails. The other providers delete the old key first, or do not rotate.
//
// AWS KMS rotates only symmetric keys. An asymmetric one is generated under a
// temporary name first, and that KMS key exists until the deletion AWS KMS
// schedules for it is due. For a symmetric key in Azure Key Vault see
// generatesNewVersion.
func rotatesInPlace(provider types.BackendType, symmetric bool) bool {
	switch provider {
	case types.BackendTypeGCPKMS, types.BackendTypeVault:
		return true
	case types.BackendTypeAWSKMS:
		return symmetric
	case types.BackendTypeAzureKV:
		return !symmetric
	default:
		return false
	}
}

// generatesNewVersion reports whether the provider, asked to generate a key
// under a name that exists, adds a version under that name and leaves the old
// one alone when it fails. Azure Key Vault does so for a symmetric key, which
// it holds as a secret.
func generatesNewVersion(provider types.BackendType, symmetric bool) bool {
	return provider == types.BackendTypeAzureKV && symmetric
}

// rotateInPlace has the provider rotate the key and returns the new version.
func (c *compositeBackend) rotateInPlace(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	// The provider's rotation addresses the key by name only, so a name this
	// keystore does not hold is refused here.
	if _, err := c.storedKey(ctx, attrs); err != nil {
		return nil, err
	}
	if err := c.backend.RotateKey(ctx, attrs); err != nil {
		return nil, &ErrKeyOperation{Operation: "rotate key", Err: err}
	}
	return c.storedKey(ctx, attrs)
}

// storedKey returns the key attrs names, symmetric or not.
func (c *compositeBackend) storedKey(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if !attrs.IsSymmetric() {
		return c.GetKey(ctx, attrs)
	}
	symBackend, ok := c.backend.(types.SymmetricKeyProvider)
	if !ok {
		return nil, ErrSymmetricNotSupported
	}
	key, err := symBackend.GetSymmetricKey(ctx, attrs)
	if err != nil {
		return nil, &ErrKeyOperation{Operation: "get key", Err: err}
	}
	return key, nil
}

// proveGeneration generates a key with the attributes of attrs under a
// temporary name and deletes it again, so a provider that cannot generate the
// key says so while the old one still exists. The temporary key is deleted
// when the generation failed too: a provider may store a key and then fail.
func (c *compositeBackend) proveGeneration(ctx context.Context, attrs *types.KeyAttributes) error {
	temporary := *attrs
	temporary.CN = attrs.CN + "-rotating-" + strings.ToLower(rand.Text())
	temporary.PIVSlot = ""
	if attrs.TPMAttributes != nil {
		// The persistent handle is the old key's place in the TPM.
		tpmAttrs := *attrs.TPMAttributes
		tpmAttrs.PersistentHandle = 0
		temporary.TPMAttributes = &tpmAttrs
	}
	if !attrs.IsSymmetric() {
		// Nothing has this name yet. A provider that finds a key under it
		// goes by a configured slot and not by the name, and would generate
		// the temporary key over the old one. Any error but "not found"
		// leaves open whether it would.
		_, err := c.backend.GetKey(ctx, &temporary)
		if err == nil {
			return &ErrKeyOperation{Operation: "rotate key that is not found by name", KeyID: attrs.CN, Err: backend.ErrOperationNotSupported}
		}
		if !errors.Is(err, backend.ErrKeyNotFound) {
			return &ErrKeyOperation{Operation: "look up temporary key during rotation", KeyID: temporary.CN, Err: err}
		}
	}

	_, genErr := c.generateForRotation(ctx, &temporary)
	// A cancelled caller must not leave the temporary key behind.
	delErr := c.DeleteKey(context.WithoutCancel(ctx), &temporary)
	if delErr != nil {
		delErr = &ErrKeyOperation{Operation: "delete temporary key during rotation", KeyID: temporary.CN, Err: delErr}
	}
	if genErr != nil {
		if delErr == nil || errors.Is(delErr, backend.ErrKeyNotFound) {
			return genErr
		}
		return errors.Join(genErr, delErr)
	}
	return delErr
}

// generateForRotation generates the key attrs describes.
func (c *compositeBackend) generateForRotation(ctx context.Context, attrs *types.KeyAttributes) (crypto.PrivateKey, error) {
	if attrs.IsSymmetric() {
		symBackend, ok := c.backend.(types.SymmetricKeyProvider)
		if !ok {
			return nil, ErrSymmetricNotSupported
		}
		key, err := symBackend.GenerateSymmetricKey(ctx, attrs)
		if err != nil {
			return nil, err
		}
		return key, nil
	}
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

// ========================================================================
// Helper Functions
// ========================================================================

// publicKey returns the public half of what a provider returned for a key: a
// key with a Public method, or the bare public key itself, which the Vault
// provider returns because the private half never leaves Vault. Any other
// value, a nil or empty public key included, has none.
func publicKey(key crypto.PrivateKey) crypto.PublicKey {
	switch k := key.(type) {
	case interface{ Public() crypto.PublicKey }:
		return k.Public()
	case *rsa.PublicKey:
		if k != nil {
			return k
		}
	case *ecdsa.PublicKey:
		if k != nil {
			return k
		}
	case ed25519.PublicKey:
		if len(k) == ed25519.PublicKeySize {
			return k
		}
	}
	return nil
}
