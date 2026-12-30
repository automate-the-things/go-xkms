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

// KeyMetadata describes a managed key.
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
	// algorithm names the key algorithm with its size or curve; empty means
	// ECDSA on P-256. One the backend does not declare is refused with an
	// error wrapping ErrInvalidInput. permit, when not nil, is then asked
	// with a placeholder public key of that algorithm, and an error of it is
	// the answer. No key is made before both have passed.
	CreateCAKey(ctx context.Context, tenantID, caID, algorithm string, permit func(crypto.PublicKey) error) (crypto.Signer, error)

	// CreateNonExportableCAKey generates the signing key of a tenant CA in
	// the backend, for a CA whose key must never leave it. algorithm names
	// the key algorithm with its size or curve; empty means ECDSA on P-256.
	// A backend that can release the key, or that cannot say it does not, is
	// refused with an error wrapping ErrKeyExportable, and no key is kept.
	CreateNonExportableCAKey(ctx context.Context, tenantID, caID, algorithm string) (crypto.Signer, error)

	// CASigner returns the signer of an existing tenant CA key.
	CASigner(ctx context.Context, tenantID, caID string) (crypto.Signer, error)

	// StoreCACertificate saves a tenant CA's certificate beside its key.
	StoreCACertificate(ctx context.Context, tenantID, caID string, cert *x509.Certificate) error

	// CACertificate returns a tenant CA's certificate.
	CACertificate(ctx context.Context, tenantID, caID string) (*x509.Certificate, error)

	// DeleteCA removes a tenant CA's key and certificate.
	DeleteCA(ctx context.Context, tenantID, caID string) error
}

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
