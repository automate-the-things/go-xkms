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

package kms

import (
	"context"
	"crypto"
	"crypto/x509"
)

// KeyPurpose identifies the purpose of a cryptographic key.
type KeyPurpose string

const (
	// KeyPurposeTenantRootCA is for tenant root CA signing keys.
	KeyPurposeTenantRootCA KeyPurpose = "tenant-root-ca"

	// KeyPurposeTenantIntermediateCA is for tenant intermediate CA signing keys.
	KeyPurposeTenantIntermediateCA KeyPurpose = "tenant-intermediate-ca"

	// KeyPurposeTenantInspectionCA is for the signing key of a tenant's
	// inspection authority.
	KeyPurposeTenantInspectionCA KeyPurpose = "tenant-inspection-ca"

	// KeyPurposeOCSP is for OCSP response signing.
	KeyPurposeOCSP KeyPurpose = "ocsp"

	// KeyPurposeCRL is for CRL signing.
	KeyPurposeCRL KeyPurpose = "crl"
)

// TenantRootCAID is the CA identifier of a tenant's root CA. A tenant's
// intermediate CAs are addressed by their own IDs.
const TenantRootCAID = "root"

// TenantInspectionCAIDPrefix begins the CA identifier of every tenant
// inspection authority, and of no other tenant CA.
const TenantInspectionCAIDPrefix = "inspection-"

// TenantCAKeys holds tenant CA signing keys and certificates in a key backend,
// addressed by tenant and CA identifier, so a tenant may hold one root and
// any number of intermediates, each with its own key. No tenant CA key lives
// outside the backend: the signers it returns sign inside it.
type TenantCAKeys interface {
	// CreateCAKey generates the signing key of a tenant CA in the backend.
	CreateCAKey(ctx context.Context, tenantID, caID string, algorithm x509.PublicKeyAlgorithm) (crypto.Signer, error)

	// CASigner returns the signer of an existing tenant CA key.
	CASigner(ctx context.Context, tenantID, caID string) (crypto.Signer, error)

	// StoreCACertificate saves a tenant CA's certificate beside its key.
	StoreCACertificate(ctx context.Context, tenantID, caID string, cert *x509.Certificate) error

	// CACertificate returns a tenant CA's certificate.
	CACertificate(ctx context.Context, tenantID, caID string) (*x509.Certificate, error)

	// DeleteCA removes a tenant CA's key and certificate.
	DeleteCA(ctx context.Context, tenantID, caID string) error
}

// InspectionCAKeys holds the signing keys of tenant inspection authorities,
// which must never leave their backend. A key is addressed by the backend and
// the algorithm it was made with as well as by tenant and CA identifier, so
// that it is found again without a listing, and never sought in a backend
// that does not hold it.
//
// Every method takes one view of the key backend and answers from it alone.
type InspectionCAKeys interface {
	// NonExportableBackend returns the identity of the key backend at hand
	// and the full name of algorithm, with its size or curve; empty means
	// ECDSA on P-256. It makes nothing. A backend known to export its keys
	// is refused with an error wrapping ErrKeyExportable, and one that
	// cannot hold a key per CA is refused too. An algorithm the backend, or
	// the device behind it when it can be asked, makes no key of is refused
	// with ErrInvalidInput. The device is the tenant's own where tenants
	// have one each (a virtual TPM), never the host's in its place. A
	// backend that does not delete a key at once is refused with an error wrapping
	// ErrKeyDeletionDeferred.
	NonExportableBackend(ctx context.Context, tenantID, algorithm string) (backend, keyAlgorithm string, err error)

	// CreateNonExportableCAKey generates the signing key of a tenant CA in
	// backend. A backend that can release the key, or that cannot say it
	// does not, is refused with an error wrapping ErrKeyExportable; the
	// error also names a key that could not be deleted again. When backend
	// is not the one at hand the error wraps ErrKeyBackendChanged. When the
	// device behind the backend turns out not to make such a key the error
	// wraps ErrInvalidInput, and no key is left. When the backend was asked
	// for the key and gave no answer, the error holds one with a method
	// OutcomeUnknown() bool that returns true: the key may still be made.
	// A key that was made and is refused is deleted. Before that ended is
	// called, unless it is nil, for the caller to store that no other key
	// follows: once the key is gone nothing else says so. When ended fails
	// the key is left, and the error says it.
	CreateNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm string, ended func(context.Context) error) (crypto.Signer, error)

	// DeleteNonExportableCAKey deletes the key made with the same
	// arguments, and a certificate stored under its name. Nil means that
	// the backend confirmed that the key is gone for good, or answered that
	// it never held one; any other answer is an error. A backend that only
	// schedules a deletion, or keeps a deleted key where it can be
	// recovered, is asked to delete the key, and the error wraps
	// ErrKeyDeletionDeferred until the provider answers that the key
	// providerKeyID is destroyed or no longer exists; a backend that cannot
	// give that answer never confirms.
	// providerKeyID is what ProviderKeyID returned before the first
	// deletion. When it is empty and the backend has such IDs, nothing is
	// asked of the provider and the error wraps ErrKeyDeletionDeferred.
	// When backend is not the one at hand the error wraps
	// ErrKeyBackendChanged and nothing is deleted. So it does when backend
	// may keep its keys in a device of one server and names no server,
	// unless the key is found here.
	DeleteNonExportableCAKey(ctx context.Context, tenantID, caID, backend, algorithm, providerKeyID string) error

	// ProviderKeyID returns the provider's own identifier of the key made
	// with the same arguments, by which the provider still knows the key
	// once its deletion is scheduled. It is to be recorded before the key is
	// deleted. It is empty when the backend deletes a key at once, cannot
	// tell later that a key is destroyed, or answers that it holds no such
	// key. Any other answer is an error: the key must not be deleted then.
	ProviderKeyID(ctx context.Context, tenantID, caID, backend, algorithm string) (string, error)

	// HeldKey returns the key of a tenant CA that the key backend at hand
	// holds, or an error wrapping ErrKeyNotFound. Any key held there is
	// returned, also one the backend would not generate today. With
	// ErrKeyNotFound the result still names the backend that was asked
	// (Backend and Unplaced), so that the caller can tell whether its answer
	// counts.
	HeldKey(ctx context.Context, tenantID, caID string) (HeldKey, error)
}

// HeldKey is a tenant CA key as one key backend holds it.
type HeldKey struct {
	// Backend is the identity of the backend. For one that may keep its keys
	// in a device of the server it names the server too, when that is known.
	Backend string
	// Unplaced is how Backend is written in a record that names no server.
	// Equal to Backend it says that this server cannot name itself. It is
	// empty for a backend every server reaches the same keys through, which
	// needs no server named.
	Unplaced string
	// Algorithm is the full name of the key's algorithm, with its size or
	// curve.
	Algorithm string
	// Public is the public key, read from the key in the backend.
	Public crypto.PublicKey
}

// KeyMetadata describes a managed key.
type KeyMetadata struct {
	// KeyID is the unique identifier for the key.
	KeyID string `json:"key_id"`

	// TenantID is the tenant that owns this key.
	TenantID string `json:"tenant_id"`

	// Purpose describes what this key is used for.
	Purpose KeyPurpose `json:"purpose"`

	// Algorithm is the key algorithm (e.g., "RSA-2048", "ECDSA-P256").
	Algorithm string `json:"algorithm"`

	// Enabled indicates whether the key is active.
	Enabled bool `json:"enabled"`

	// CreatedAt is when the key was created (Unix timestamp).
	CreatedAt int64 `json:"created_at"`
}

// KMSService provides key management operations for tenant CA signing.
// It abstracts the underlying KMS/go-xkms integration.
type KMSService interface {
	// CreateSigningKey creates a new signing key for the specified tenant.
	// The key is stored securely in the underlying KMS backend.
	CreateSigningKey(ctx context.Context, tenantID string, purpose KeyPurpose, algorithm string) (*KeyMetadata, error)

	// GetSigningKey retrieves a signing key for the specified tenant and purpose.
	// Returns a crypto.Signer interface for signing operations.
	GetSigningKey(ctx context.Context, tenantID string, purpose KeyPurpose) (crypto.Signer, error)

	// ListSigningKeys lists all signing keys for a tenant.
	ListSigningKeys(ctx context.Context, tenantID string) ([]*KeyMetadata, error)

	// DeleteSigningKey deletes a signing key.
	// This is a destructive operation - use with caution.
	DeleteSigningKey(ctx context.Context, tenantID string, keyID string) error

	// EnableSigningKey enables a previously disabled key.
	EnableSigningKey(ctx context.Context, tenantID string, keyID string) error

	// DisableSigningKey disables a key without deleting it.
	DisableSigningKey(ctx context.Context, tenantID string, keyID string) error

	// StoreCertificate stores a certificate for a tenant's CA.
	// This is typically called after generating/signing a tenant CA certificate.
	StoreCertificate(ctx context.Context, tenantID string, purpose KeyPurpose, certDER []byte) error

	// GetCertificate retrieves a certificate for a tenant's CA.
	// Returns the DER-encoded certificate.
	GetCertificate(ctx context.Context, tenantID string, purpose KeyPurpose) ([]byte, error)

	// DeleteCertificate deletes a tenant's CA certificate.
	DeleteCertificate(ctx context.Context, tenantID string, purpose KeyPurpose) error
}

// TenantCAFactory creates CA instances for tenants using KMS-managed keys.
type TenantCAFactory interface {
	// CreateTenantCA creates a new CA for a tenant using a KMS-managed signing key.
	// If the key doesn't exist, it will be created with the specified algorithm.
	CreateTenantCA(ctx context.Context, tenantID string, purpose KeyPurpose, algorithm string) (interface{}, error)

	// GetTenantCA retrieves an existing tenant CA.
	// Returns nil if the tenant doesn't have a CA configured.
	GetTenantCA(ctx context.Context, tenantID string, purpose KeyPurpose) (interface{}, error)
}
