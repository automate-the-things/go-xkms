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
	"errors"
	"fmt"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// Core keystore errors
var (
	// ErrAlreadyInitialized indicates the xkms has already been initialized.
	ErrAlreadyInitialized = errors.New("keystore: already initialized")

	// ErrNotInitialized indicates the xkms has not been initialized.
	ErrNotInitialized = errors.New("keystore: not initialized")

	// ErrNilConfig indicates a nil configuration was provided.
	ErrNilConfig = errors.New("keystore: config cannot be nil")

	// ErrNoBackendsConfigured indicates no backends were provided in the configuration.
	ErrNoBackendsConfigured = errors.New("keystore: at least one backend must be configured")

	// ErrInvalidBackendConfigValue is returned when a per-backend
	// configuration map (BackendConfigs / AutoConfig) carries a key whose
	// value cannot be parsed as the type that key requires, e.g. a
	// non-boolean value for a boolean switch such as
	// "allow_local_vault_url".
	ErrInvalidBackendConfigValue = errors.New("keystore: invalid backend configuration value")

	// ErrInvalidBackendName is returned when a configured backend or key
	// provider is registered under a name the canonical validator refuses.
	//
	// RegisterServiceBackend has always validated the name it is given.
	// Initialize took its maps verbatim, so the single-registration path was
	// guarded and the bulk entry point — which is exported to embedders as
	// ServiceInitialize — was not.
	ErrInvalidBackendName = errors.New("keystore: invalid backend name in configuration")

	// ErrNilBackend is returned when a backend is registered as nil: it
	// has no key provider, and every scan of the registry (discovery,
	// ListBackends) would dereference it.
	ErrNilBackend = errors.New("keystore: backend cannot be nil")

	// ErrTenantRecordsPending is returned while the daemon has declared
	// that it will wire tenant records (AwaitTenantRecords) and has not
	// yet done so (SetTenantRecords): until then no one can tell which CA
	// issues a tenant's certificates, so issuance and the policy checks
	// that read the tenant issuers refuse rather than assume the
	// service-wide CA.
	ErrTenantRecordsPending = errors.New("xkms: the tenant issuer records are not wired yet")

	// ErrNoDefaultBackend is returned when no default backend is set.
	ErrNoDefaultBackend = errors.New("keystore: no default backend configured")

	// ErrDefaultBackendNotFound indicates the specified default backend was not found
	// in the configured backends map.
	ErrDefaultBackendNotFound = errors.New("keystore: default backend not found in configured backends")

	// ErrInvalidKeyType indicates an unsupported or invalid key type.
	ErrInvalidKeyType = errors.New("keystore: invalid key type")

	// ErrInvalidKeyAlgorithm indicates an unsupported or invalid key algorithm.
	ErrInvalidKeyAlgorithm = errors.New("keystore: invalid key algorithm")

	// ErrInvalidPassword indicates the provided password is invalid.
	ErrInvalidPassword = errors.New("keystore: invalid password")

	// ErrInvalidPasswordLength indicates the password does not meet length requirements.
	ErrInvalidPasswordLength = errors.New("keystore: invalid password length")

	// ErrPasswordRequired indicates a password is required but was not provided.
	ErrPasswordRequired = errors.New("keystore: password required")

	// ErrSOPinRequired indicates a security officer PIN is required.
	ErrSOPinRequired = errors.New("keystore: security officer PIN required")

	// ErrUserPinRequired indicates a user PIN is required.
	ErrUserPinRequired = errors.New("keystore: user PIN required")

	// ErrInvalidKeyAttributes indicates the key attributes are invalid or incomplete.
	ErrInvalidKeyAttributes = errors.New("keystore: invalid key attributes")

	// errInvalidRevocationReason reports a revocation reason RFC 5280
	// §5.3.1 leaves unassigned (7, or anything outside 0-10).
	errInvalidRevocationReason = errors.New("keystore: unassigned revocation reason")

	// ErrInvalidParentAttributes indicates the parent key attributes are invalid.
	ErrInvalidParentAttributes = errors.New("keystore: invalid parent key attributes")

	// ErrInvalidRSAAttributes indicates the RSA key attributes are invalid.
	ErrInvalidRSAAttributes = errors.New("keystore: invalid RSA key attributes")

	// ErrInvalidECCAttributes indicates the ECC key attributes are invalid.
	ErrInvalidECCAttributes = errors.New("keystore: invalid ECC key attributes")

	// ErrInvalidCurve indicates an unsupported elliptic curve.
	ErrInvalidCurve = errors.New("keystore: invalid ECC curve")

	// ErrInvalidHashFunction indicates an unsupported or invalid hash function.
	ErrInvalidHashFunction = errors.New("keystore: invalid hash function")

	// ErrBatchSize indicates an EncryptBatch or DecryptBatch request with no
	// items or more than transport.MaxBatchItems.
	ErrBatchSize = errors.New("keystore: invalid batch size")

	// ErrRandomLength indicates a GenerateRandom length outside 1 to
	// transport.MaxRandomBytes.
	ErrRandomLength = errors.New("keystore: invalid random length")

	// ErrDataKeySize indicates a data key size other than 16, 24 or 32 bytes.
	ErrDataKeySize = errors.New("keystore: invalid data key size")

	// ErrHMACRefused indicates an HMAC the standard library refuses, such as
	// a key shorter than FIPS 140-3 allows under GODEBUG=fips140=only.
	ErrHMACRefused = errors.New("keystore: hmac refused")

	// ErrEd25519DigestInput indicates a request handed an Ed25519 key a
	// digest (data_is_digest). Ed25519 signs the message itself (RFC 8032),
	// so a signature over a digest would verify only against that digest.
	ErrEd25519DigestInput = errors.New("keystore: Ed25519 signs the message, not a digest")

	// ErrInvalidKDFAlgorithm indicates a key derivation function algorithm name
	// that this binary does not implement. It exists so an unrecognized name is
	// refused rather than answered with the HKDF default: a caller that asked
	// for SP 800-108 and silently received HKDF keying material has no way to
	// tell from the response that it derived the wrong key.
	ErrInvalidKDFAlgorithm = errors.New("keystore: invalid KDF algorithm")

	// ErrInvalidSignature indicates a malformed or undecodable signature value.
	ErrInvalidSignature = errors.New("keystore: invalid signature encoding")

	// ErrInvalidSignatureAlgorithm indicates an unsupported signature algorithm.
	ErrInvalidSignatureAlgorithm = errors.New("keystore: invalid signature algorithm")

	// ErrInvalidSignatureScheme indicates an invalid signature scheme.
	ErrInvalidSignatureScheme = errors.New("keystore: invalid signature scheme")

	// ErrInvalidPrivateKey indicates the private key is invalid or malformed.
	ErrInvalidPrivateKey = errors.New("keystore: invalid private key")

	// ErrInvalidPrivateKeyRSA indicates the RSA private key is invalid.
	ErrInvalidPrivateKeyRSA = errors.New("keystore: invalid RSA private key")

	// ErrInvalidPrivateKeyECDSA indicates the ECDSA private key is invalid.
	ErrInvalidPrivateKeyECDSA = errors.New("keystore: invalid ECDSA private key")

	// ErrInvalidPrivateKeyEd25519 indicates the Ed25519 private key is invalid.
	ErrInvalidPrivateKeyEd25519 = errors.New("keystore: invalid Ed25519 private key")

	// ErrInvalidOpaquePrivateKey indicates the opaque private key is invalid.
	ErrInvalidOpaquePrivateKey = errors.New("keystore: invalid opaque private key")

	// ErrInvalidPublicKeyRSA indicates the RSA public key is invalid.
	ErrInvalidPublicKeyRSA = errors.New("keystore: invalid RSA public key")

	// ErrInvalidPublicKeyECDSA indicates the ECDSA public key is invalid.
	ErrInvalidPublicKeyECDSA = errors.New("keystore: invalid ECDSA public key")

	// ErrInvalidKeyStore indicates the xkms instance is invalid.
	ErrInvalidKeyStore = errors.New("keystore: invalid key store")

	// ErrInvalidKeyID indicates the key identifier is invalid.
	ErrInvalidKeyID = errors.New("keystore: invalid key ID")

	// ErrMissingAlgorithm indicates a GenerateKeyRequest carries no Algorithm.
	// KeyType is a purpose (SIGNING, TLS, ...), not an algorithm name, and no
	// longer doubles as one when Algorithm is empty.
	ErrMissingAlgorithm = errors.New("keystore: algorithm is required")

	// ErrKeyAlreadyExists indicates a key with the same identifier already
	// exists. It is an alias of backend.ErrKeyAlreadyExists so a
	// get-or-generate caller recognizes a lost generate race with
	// errors.Is(err, backend.ErrKeyAlreadyExists) (go-xkms#1599).
	ErrKeyAlreadyExists = backend.ErrKeyAlreadyExists

	// ErrKeyNotFound indicates the requested key was not found.
	ErrKeyNotFound = errors.New("keystore: key not found")

	// ErrInvalidKeyPartition indicates an invalid storage partition.
	ErrInvalidKeyPartition = errors.New("keystore: invalid key partition")

	// ErrInvalidBlobName indicates an invalid blob name.
	ErrInvalidBlobName = errors.New("keystore: invalid blob name")

	// ErrInvalidEncoding indicates invalid base64 or other data encoding.
	ErrInvalidEncoding = errors.New("keystore: invalid data encoding")

	// ErrInvalidEncodingPEM indicates invalid PEM encoding.
	ErrInvalidEncodingPEM = errors.New("keystore: invalid PEM encoding")

	// ErrInvalidCertificate indicates a well-formed PEM CERTIFICATE block
	// whose DER content is not a parseable X.509 certificate.
	ErrInvalidCertificate = errors.New("keystore: invalid certificate")

	// ErrUnsupportedKeyAlgorithm indicates an unsupported key algorithm.
	ErrUnsupportedKeyAlgorithm = errors.New("keystore: unsupported key algorithm")

	// ErrInvalidBoardID indicates a trusted-firmware board id that is empty
	// or malformed.
	ErrInvalidBoardID = errors.New("keystore: invalid board id")

	// ErrOTAImageAlgorithm indicates an OTA image-signing key algorithm
	// other than ES256.
	ErrOTAImageAlgorithm = errors.New("keystore: OTA image keys are ES256 only")

	// ErrInvalidSignerOpts indicates invalid signer options.
	ErrInvalidSignerOpts = errors.New("keystore: invalid signer opts")

	// ErrInvalidPermanentIdentifier indicates an invalid permanent identifier.
	ErrInvalidPermanentIdentifier = errors.New("keystore: invalid permanent-identifier")

	// ErrFileIntegrityCheckFailed indicates a file integrity verification failed.
	ErrFileIntegrityCheckFailed = errors.New("keystore: file integrity check failed")

	// ErrSignatureVerification indicates signature verification failed.
	ErrSignatureVerification = errors.New("keystore: signature verification failed")

	// ErrInvalidKeyedHashSecret indicates an invalid keyed hash secret.
	ErrInvalidKeyedHashSecret = errors.New("keystore: invalid keyed hash secret")

	// ErrIssuerAttributeRequired indicates the issuer common name is required.
	ErrIssuerAttributeRequired = errors.New("keystore: issuer common name attribute required")

	// ErrInvalidJOSESignatureAlgorithm indicates an invalid JOSE signature algorithm.
	ErrInvalidJOSESignatureAlgorithm = errors.New("keystore: invalid JOSE signature algorithm")

	// ErrNilCertificate indicates a nil certificate was provided.
	ErrNilCertificate = errors.New("keystore: certificate cannot be nil")

	// ErrNilPrivateKey indicates a nil private key was provided.
	ErrNilPrivateKey = errors.New("keystore: nil private key")
)

// Backend-specific errors
var (
	// ErrFileAlreadyExists indicates a file already exists in the backend.
	ErrFileAlreadyExists = errors.New("keystore: file already exists")

	// ErrFileNotFound indicates a file was not found in the backend.
	ErrFileNotFound = errors.New("keystore: file not found")

	// ErrBackendNotSupported indicates the backend is not supported.
	ErrBackendNotSupported = errors.New("keystore: backend not supported")

	// ErrBackendNotInitialized indicates the backend has not been initialized.
	ErrBackendNotInitialized = errors.New("keystore: backend not initialized")

	// ErrBackendNotFound indicates the backend is not registered in the registry.
	ErrBackendNotFound = errors.New("keystore: backend not found")

	// ErrBackendRequired indicates a backend is required but was not provided.
	ErrBackendRequired = errors.New("keystore: backend is required")

	// ErrBackendClosed indicates the backend has been closed and cannot be used.
	ErrBackendClosed = errors.New("keystore: backend is closed")

	// ErrKeyProviderNotFound indicates the key provider is not registered.
	ErrKeyProviderNotFound = errors.New("keystore: key provider not found")
)

// Storage errors
var (
	// ErrCertStorageRequired indicates certificate storage is required but was not provided.
	ErrCertStorageRequired = errors.New("keystore: certificate storage is required")

	// ErrStorageClosed indicates the storage has been closed and cannot be used.
	ErrStorageClosed = errors.New("keystore: storage is closed")

	// ErrCertNotFound indicates the requested certificate was not found.
	ErrCertNotFound = errors.New("keystore: certificate not found")

	// ErrCertAlreadyExists indicates a certificate with the same identifier already exists.
	ErrCertAlreadyExists = errors.New("keystore: certificate already exists")

	// ErrCertChainNotFound indicates the requested certificate chain was not found.
	ErrCertChainNotFound = errors.New("keystore: certificate chain not found")
)

// Operation errors
var (
	// ErrOperationNotSupported indicates the operation is not supported.
	ErrOperationNotSupported = errors.New("keystore: operation not supported")

	// ErrOperationFailed indicates a generic operation failure.
	ErrOperationFailed = errors.New("keystore: operation failed")

	// ErrDecryptionFailed indicates decryption failed.
	ErrDecryptionFailed = errors.New("keystore: decryption failed")

	// ErrEncryptionFailed indicates encryption failed.
	ErrEncryptionFailed = errors.New("keystore: encryption failed")

	// ErrSigningFailed indicates signing operation failed.
	ErrSigningFailed = errors.New("keystore: signing failed")

	// ErrSignatureEncoding indicates a backend answered an ECDSA sign with
	// bytes that are not the ASN.1 DER form of a signature by the key.
	ErrSignatureEncoding = errors.New("keystore: ECDSA signature is not ASN.1 DER")

	// ErrVerificationFailed indicates verification operation failed.
	ErrVerificationFailed = errors.New("keystore: verification failed")

	// ErrKeySigningNotSupported indicates the key does not support signing operations.
	ErrKeySigningNotSupported = errors.New("keystore: key does not support signing operations")

	// ErrKeyDecryptionNotSupported indicates the key does not support decryption operations.
	ErrKeyDecryptionNotSupported = errors.New("keystore: key does not support decryption operations")

	// ErrSymmetricNotSupported indicates the backend does not support symmetric operations.
	ErrSymmetricNotSupported = errors.New("keystore: backend does not support symmetric operations")

	// ErrImportExportNotSupported indicates the backend does not support import/export operations.
	ErrImportExportNotSupported = errors.New("keystore: backend does not support import/export operations")

	// ErrWeakOAEPHash indicates that an RSA-OAEP operation was requested with a
	// hash algorithm weaker than SHA-256.  SHA-1 OAEP is rejected on both wrap
	// and unwrap because no blobs were ever persisted with SHA-1 OAEP in this
	// codebase — the wrap path has always defaulted to SHA-256.
	ErrWeakOAEPHash = errors.New("keystore: RSA-OAEP hash must be SHA-256 or stronger")

	// ErrLegacyWrapDisabled indicates a wrap or unwrap named one of the
	// key-wrap constructions that authenticate nothing — RSA_PKCS1_V1_5,
	// AES_CBC_PAD or AES_CBC — while the process-wide policy refuses them.
	//
	// It is a policy refusal, not a missing feature, and the two must stay
	// distinguishable: an operator who sees "unsupported algorithm" goes
	// looking for an unimplemented mechanism, while this one is answered by a
	// configuration setting. The wrapping ErrValidation carries the mechanism
	// name, why it is gated, and the setting that enables it.
	ErrLegacyWrapDisabled = errors.New("keystore: unauthenticated key wrapping is disabled by policy")
)

// Sealing errors
var (
	// ErrSealingNotSupported indicates the backend does not support sealing operations.
	ErrSealingNotSupported = errors.New("keystore: sealing not supported")

	// ErrSealingFailed indicates sealing operation failed.
	ErrSealingFailed = errors.New("keystore: sealing failed")

	// ErrUnsealingFailed indicates unsealing operation failed.
	ErrUnsealingFailed = errors.New("keystore: unsealing failed")

	// ErrInvalidSealedData indicates the sealed data is invalid or malformed.
	ErrInvalidSealedData = errors.New("keystore: invalid sealed data")

	// ErrSealNotTenantBound indicates a backend whose sealing is not bound to
	// any key, so a blob it seals for one tenant would unseal for every other
	// tenant that holds the blob. A tenant-scoped view refuses to seal or
	// unseal on such a backend (go-xkms#1228).
	ErrSealNotTenantBound = errors.New("keystore: sealing on this backend is not bound to a tenant")

	// ErrTPMPolicyNotSupported indicates a TPM policy was named for a key or
	// sealed object on a backend that is not a TPM.
	ErrTPMPolicyNotSupported = errors.New("keystore: a TPM policy applies to TPM2 keys and sealed objects only")

	// ErrTPMSealedObjectKeyIDRequired indicates a TPM2 unseal without the
	// key ID naming the sealed object: every TPM2 seal creates its own
	// object and returns its key ID, so there is no default object to fall
	// back to.
	ErrTPMSealedObjectKeyIDRequired = errors.New("keystore: a TPM2 unseal needs the key ID its seal returned")

	// ErrTPMPolicyBranchUpdate indicates a TPM policy update named a branch
	// without signed reference values, or reference values without a
	// branch; a branch is updated only from reference values.
	ErrTPMPolicyBranchUpdate = errors.New("keystore: a TPM policy branch update needs both the branch and its signed reference values")
)

// Subsystem errors
var (
	// ErrNotConfigured is returned when a subsystem method is called but that
	// subsystem has not been wired into the XKMSService via its setter.
	ErrNotConfigured = errors.New("keystore: subsystem not configured")

	// ErrWebAuthnTenantNotRouted is returned when a WebAuthn ceremony names
	// a tenant but no tenant router is installed and the installed relying
	// party serves another tenant: the request fails closed rather than
	// authenticating against the default tenant (go-xkms#2319).
	ErrWebAuthnTenantNotRouted = errors.New("keystore: webauthn tenant not routed")

	// ErrNotSupported is returned when a requested operation is not supported
	// by the current configuration (e.g., TCG operations on a non-TCG CA).
	ErrNotSupported = errors.New("keystore: operation not supported")

	// ErrEmailRequired is returned when a user is created without the canonical
	// email login key. xkms resolves logins and WebAuthn enrollment through it,
	// so a user without one is provisioned and unreachable.
	ErrEmailRequired = errors.New("users: email is required; it is the canonical login key")

	// ErrBootstrapListenerNotEnabled is returned by BootstrapListenerKeys
	// when no trust-bootstrap listener has published its public keys: either
	// none is configured for this server, or startup has not yet reached
	// publication (pkg/server's startNoiseBootstrap goroutine).
	ErrBootstrapListenerNotEnabled = errors.New("keystore: bootstrap listener not enabled")

	// ErrReservedSecretName is returned by the platform-secrets operations for
	// a name inside the backend-credential namespace (credentials/<name>). A
	// credential's value is write-only: only the credentials service reads it,
	// and it is reached through the credential API, never platform secrets
	// (go-xkms#1465).
	ErrReservedSecretName = errors.New("seal store: name is reserved for backend credentials")
)

// Auto-initialization errors
var (
	// ErrNoBackendsAvailable indicates no backends could be initialized during
	// auto-initialization. This occurs when all registered backend factories
	// fail to create their respective KeyProviders.
	ErrNoBackendsAvailable = errors.New("keystore: no backends available")

	// ErrNoFactoriesRegistered indicates no backend factories have been registered.
	// This should not occur in normal operation since software, pkcs8, symmetric,
	// and tpm2 backends always register factories.
	ErrNoFactoriesRegistered = errors.New("keystore: no backend factories registered")
)

// Servicer request validation errors
var (
	// ErrNilRequest indicates a nil request was provided to a servicer method.
	ErrNilRequest = errors.New("keystore: request cannot be nil")

	// ErrMigrationInProgress indicates an enable-encryption migration is already
	// running for the requested barrier scope. The async migration is
	// single-flight per scope to prevent two concurrent migrations from
	// corrupting the partially-migrated barrier.
	ErrMigrationInProgress = errors.New("keystore: encryption migration already in progress for this scope")

	// ErrNilData indicates nil or empty data was provided where data is required.
	ErrNilData = errors.New("keystore: data cannot be nil or empty")

	// ErrEmptyChain indicates an empty certificate chain was provided.
	ErrEmptyChain = errors.New("keystore: certificate chain cannot be empty")
)

// Tenant errors
var (
	// ErrTenantIDRequired is returned when a tenant ID is empty.
	ErrTenantIDRequired = errors.New("keystore: tenant ID is required")

	// ErrTenantNameRequired is returned when a tenant name is empty.
	ErrTenantNameRequired = errors.New("keystore: tenant name is required")

	// ErrInvalidTenantID is returned when tenant creation refuses an ID that
	// is not a SPIFFE trust-domain name or is the cluster trust domain. The
	// error also unwraps to the pkg/spiffe sentinel that names the reason.
	ErrInvalidTenantID = errors.New("keystore: invalid tenant ID")

	// ErrTenantServiceNotConfigured is returned when a tenant operation is
	// attempted but the composed go-qrdb TenantService (SetTenantService) has
	// not been wired. There is no fallback: every tenant operation requires
	// the TenantService.
	ErrTenantServiceNotConfigured = errors.New("keystore: tenant service not configured")

	// ErrTenantStatusInvalid is matched by a TenantInvalidStatusError: a
	// tenant list filter names a status go-qrdb does not know.
	ErrTenantStatusInvalid = errors.New("keystore: invalid tenant status")

	// ErrTenantRecordsNotConfigured is returned when a tenant is created with
	// CA issuance settings but no keeper of tenant records is wired to hold
	// them (SetTenantRecords).
	ErrTenantRecordsNotConfigured = errors.New("keystore: tenant records not configured")

	// ErrTenantPassphraseRequired is returned when a tenant barrier is
	// initialized or unsealed with the passphrase (software) strategy but the
	// caller supplied no passphrase. The server never generates a tenant
	// secret on the caller's behalf, so an empty passphrase is a hard error
	// rather than a derived fallback (§3.6).
	ErrTenantPassphraseRequired = errors.New("keystore: tenant passphrase is required")

	// ErrTenantSharesRequired is returned when a tenant barrier is unsealed
	// with the shamir strategy but the caller supplied no recovery share.
	ErrTenantSharesRequired = errors.New("keystore: tenant recovery share is required")

	// ErrTenantStrategyConflict is returned when the strategy named in a
	// TenantBarrierInit request does not match the strategy the tenant
	// barrier was registered with. The seal strategy is fixed at registration
	// time and cannot be changed at initialization time.
	ErrTenantStrategyConflict = errors.New("keystore: tenant barrier strategy conflict")
)

// ========================================================================
// Typed Error Structs
// ========================================================================

// ErrValidation represents a validation error with context about what was invalid.
// It wraps an underlying sentinel error (e.g., ErrInvalidKeyIDFormat, ErrInvalidKeyName).
type ErrValidation struct {
	Sentinel error
	Detail   string
}

// Error returns the error message.
func (e *ErrValidation) Error() string {
	if e.Detail == "" {
		return e.Sentinel.Error()
	}
	return fmt.Sprintf("%s: %s", e.Sentinel.Error(), e.Detail)
}

// Unwrap returns the underlying sentinel error, enabling errors.Is.
func (e *ErrValidation) Unwrap() error { return e.Sentinel }

// ErrBackendLookup represents errors when looking up or resolving backends.
// It wraps an underlying sentinel error (e.g., ErrBackendNotFound, ErrKeyProviderNotFound).
type ErrBackendLookup struct {
	Sentinel error
	Name     string
}

// Error returns the error message.
func (e *ErrBackendLookup) Error() string {
	if e.Name == "" {
		return e.Sentinel.Error()
	}
	return fmt.Sprintf("%s: %s", e.Sentinel.Error(), e.Name)
}

// Unwrap returns the underlying sentinel error.
func (e *ErrBackendLookup) Unwrap() error { return e.Sentinel }

// ErrBackendUnsupported represents errors when a backend does not support
// a required operation (e.g., import/export, symmetric, sealing).
type ErrBackendUnsupported struct {
	Sentinel error
	Backend  string
	Detail   string

	// Cause optionally names precisely what is unsupported, as a
	// backend-layer sentinel -- backend.ErrExportNotSupported for the side of
	// a copy that exports, say. errors.Is matches it as well as Sentinel.
	Cause error
}

// Error returns the error message.
func (e *ErrBackendUnsupported) Error() string {
	if e.Backend != "" && e.Detail != "" {
		return fmt.Sprintf("%s: backend %s: %s", e.Sentinel.Error(), e.Backend, e.Detail)
	}
	if e.Backend != "" {
		return fmt.Sprintf("%s: %s", e.Sentinel.Error(), e.Backend)
	}
	return e.Sentinel.Error()
}

// Unwrap returns the sentinel and, when set, the precise cause, so errors.Is
// and errors.As match either.
func (e *ErrBackendUnsupported) Unwrap() []error {
	if e.Cause != nil {
		return []error{e.Sentinel, e.Cause}
	}
	return []error{e.Sentinel}
}

// ErrOperationWrap represents an operation error that wraps an underlying cause.
// Used for signing, encryption, decryption, verification, and general operation failures.
// It supports Go 1.20+ multi-error unwrapping via Unwrap() []error, exposing both
// the sentinel error and the wrapped cause error to errors.Is/errors.As.
type ErrOperationWrap struct {
	Sentinel error
	Detail   string
	Err      error
}

// Error returns the error message.
func (e *ErrOperationWrap) Error() string {
	parts := e.Sentinel.Error()
	if e.Detail != "" {
		parts += ": " + e.Detail
	}
	if e.Err != nil {
		parts += ": " + e.Err.Error()
	}
	return parts
}

// Unwrap returns both the sentinel and the wrapped cause error, enabling
// errors.Is and errors.As to match against either error in the chain.
// This uses Go 1.20+ multi-error unwrapping.
func (e *ErrOperationWrap) Unwrap() []error {
	if e.Err != nil {
		return []error{e.Sentinel, e.Err}
	}
	return []error{e.Sentinel}
}

// ErrKeyIDParse represents a key ID parsing or validation error.
type ErrKeyIDParse struct {
	Err error
}

// Error returns the error message.
func (e *ErrKeyIDParse) Error() string {
	return fmt.Sprintf("invalid key ID: %v", e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrKeyIDParse) Unwrap() error { return e.Err }

// ErrBackendNameValidation represents a backend name validation error.
type ErrBackendNameValidation struct {
	Err error
}

// Error returns the error message.
func (e *ErrBackendNameValidation) Error() string {
	return fmt.Sprintf("invalid backend name: %v", e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrBackendNameValidation) Unwrap() error { return e.Err }

// ErrKeyIDValidation reports a key ID the storage identifier cannot round
// trip. It wraps the validator's own constraint error and unwraps to
// ErrInvalidKeyID so a caller can match either the specific reason or the
// general sentinel.
type ErrKeyIDValidation struct {
	Err error
}

// Error returns the error message.
func (e *ErrKeyIDValidation) Error() string {
	return fmt.Sprintf("invalid key ID: %v", e.Err)
}

// Unwrap returns the sentinel and the underlying constraint so errors.Is
// matches both.
func (e *ErrKeyIDValidation) Unwrap() []error { return []error{ErrInvalidKeyID, e.Err} }

// ErrKeyProviderNameValidation represents a key provider name validation error.
type ErrKeyProviderNameValidation struct {
	Err error
}

// Error returns the error message.
func (e *ErrKeyProviderNameValidation) Error() string {
	return fmt.Sprintf("invalid key provider name: %v", e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrKeyProviderNameValidation) Unwrap() error { return e.Err }

// ErrCertOperation represents a certificate storage operation error.
type ErrCertOperation struct {
	Operation string
	Err       error
}

// Error returns the error message.
func (e *ErrCertOperation) Error() string {
	return fmt.Sprintf("failed to %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrCertOperation) Unwrap() error { return e.Err }

// ErrKeyOperation represents a key management operation error.
type ErrKeyOperation struct {
	Operation string
	KeyID     string
	Err       error
}

// Error returns the error message.
func (e *ErrKeyOperation) Error() string {
	if e.KeyID != "" {
		return fmt.Sprintf("failed to %s key %s: %v", e.Operation, e.KeyID, e.Err)
	}
	return fmt.Sprintf("failed to %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrKeyOperation) Unwrap() error { return e.Err }

// ErrCryptoOperation represents a cryptographic operation error (signer, decrypter, etc.).
type ErrCryptoOperation struct {
	Operation string
	KeyID     string
	Err       error
}

// Error returns the error message.
func (e *ErrCryptoOperation) Error() string {
	if e.KeyID != "" {
		return fmt.Sprintf("failed to get %s for key %s: %v", e.Operation, e.KeyID, e.Err)
	}
	return fmt.Sprintf("failed to get %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrCryptoOperation) Unwrap() error { return e.Err }

// ErrCAOperation represents a CA operation error.
type ErrCAOperation struct {
	Operation string
	Err       error
}

// Error returns the error message.
func (e *ErrCAOperation) Error() string {
	return fmt.Sprintf("ca: %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrCAOperation) Unwrap() error { return e.Err }

// ErrUserOperation represents a user management operation error.
type ErrUserOperation struct {
	Operation string
	Err       error
}

// Error returns the error message.
func (e *ErrUserOperation) Error() string {
	return fmt.Sprintf("keystore: failed to %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrUserOperation) Unwrap() error { return e.Err }

// ErrAuditOperation represents a failure of an audit-plane operation carried
// out against the embedded go-qrdb node's audit chain.
type ErrAuditOperation struct {
	Operation string
	Err       error
}

// Error returns the error message.
func (e *ErrAuditOperation) Error() string {
	return fmt.Sprintf("audit: failed to %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrAuditOperation) Unwrap() error { return e.Err }

// ErrWebAuthnCeremony represents a failure during a WebAuthn/FIDO2 ceremony
// (registration or authentication) carried out through the WebAuthn service.
type ErrWebAuthnCeremony struct {
	// Operation names the ceremony step that failed (e.g., "begin registration",
	// "parse attestation", "finish registration").
	Operation string
	Err       error
}

// Error returns the error message.
func (e *ErrWebAuthnCeremony) Error() string {
	return fmt.Sprintf("keystore: webauthn %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrWebAuthnCeremony) Unwrap() error { return e.Err }

// ErrUnknownRole is returned when a role name cannot be resolved to a role
// defined in the embedded qrdb node.
type ErrUnknownRole struct {
	Role string
}

// Error returns the error message.
func (e *ErrUnknownRole) Error() string {
	return fmt.Sprintf("keystore: unknown role %q", e.Role)
}

// ErrInviteUnusable is the single opaque answer every unusable invitation
// gets: absent, expired and already-redeemed are indistinguishable to an
// unauthenticated caller (go-xkms#1294 part B). Telling a stranger a token
// exists but is spent confirms a real user was invited — the enumeration an
// opaque token exists to prevent. Every invite-redemption entry point
// collapses qrdbsdk.ErrInviteNotFound, ErrInviteExpired,
// ErrInviteAlreadyRedeemed and ErrInviteEmptyToken into this one value; see
// classifyInviteError.
var ErrInviteUnusable = errors.New("invite: link is not valid")

// ErrInviteActivated is returned when an invitation activated its account but
// could not be marked redeemed. A repeat is refused, because the account is no
// longer pending; the caller signs in instead.
var ErrInviteActivated = errors.New("the account is active, sign in")

// ErrPIVCertDecode is returned when an invite's PIV activation certificate
// cannot be decoded from PEM or parsed as an X.509 certificate.
type ErrPIVCertDecode struct {
	Reason string
}

// Error returns the error message.
func (e *ErrPIVCertDecode) Error() string {
	return fmt.Sprintf("invite: piv certificate decode: %s", e.Reason)
}

// ErrPIVCertRejected is returned when an invite's PIV activation certificate
// fails chain verification against the CA's trust roots.
type ErrPIVCertRejected struct {
	Err error
}

// Error returns the error message.
func (e *ErrPIVCertRejected) Error() string {
	return fmt.Sprintf("invite: piv certificate chain verification failed: %v", e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrPIVCertRejected) Unwrap() error { return e.Err }

// ErrSealOperation represents a sealing/unsealing operation error.
type ErrSealOperation struct {
	Operation string
	Err       error
}

// Error returns the error message.
func (e *ErrSealOperation) Error() string {
	return fmt.Sprintf("failed to %s data: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrSealOperation) Unwrap() error { return e.Err }

// ErrSealBackendMismatch represents a sealed data backend mismatch error:
// the sealed data names a different backend than the one asked to unseal it.
// It matches ErrBackendMismatch and, because the sealed data itself is what
// does not fit, types.ErrSealedDataAuthentication.
type ErrSealBackendMismatch struct {
	SealedBy types.BackendType
	Current  types.BackendType
}

// Error returns the error message.
func (e *ErrSealBackendMismatch) Error() string {
	return fmt.Sprintf("%s: sealed data was created by %s, but current key provider is %s",
		ErrBackendMismatch.Error(), e.SealedBy, e.Current)
}

// Unwrap returns the sentinels the mismatch matches: ErrBackendMismatch and
// types.ErrSealedDataAuthentication.
func (e *ErrSealBackendMismatch) Unwrap() []error {
	return []error{ErrBackendMismatch, types.ErrSealedDataAuthentication}
}

// ErrBackendClose represents a multi-backend close failure.
type ErrBackendClose struct {
	Errs []error
}

// Error returns the error message.
func (e *ErrBackendClose) Error() string {
	return fmt.Sprintf("failed to close %d backend(s): %v", len(e.Errs), e.Errs)
}

// Unwrap returns nil since this aggregates multiple errors.
func (e *ErrBackendClose) Unwrap() []error { return e.Errs }

// ErrBackendCloseItem represents a single backend close error.
type ErrBackendCloseItem struct {
	Backend string
	Err     error
}

// Error returns the error message.
func (e *ErrBackendCloseItem) Error() string {
	return fmt.Sprintf("backend %s: %v", e.Backend, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrBackendCloseItem) Unwrap() error { return e.Err }

// ErrPEMBlock represents an unexpected PEM block type error.
type ErrPEMBlock struct {
	Expected string
	Got      string
}

// Error returns the error message.
func (e *ErrPEMBlock) Error() string {
	return fmt.Sprintf("%s: expected %s block, got %s", ErrInvalidEncodingPEM.Error(), e.Expected, e.Got)
}

// Unwrap returns the underlying sentinel error.
func (e *ErrPEMBlock) Unwrap() error { return ErrInvalidEncodingPEM }

// ErrCertificateParse reports DER certificate content that x509 could not
// parse. It matches ErrInvalidCertificate, so every transport classifies it
// as a fault in the request, and unwraps to the parser's own error.
type ErrCertificateParse struct {
	Err error
}

// Error returns the error message.
func (e *ErrCertificateParse) Error() string {
	return fmt.Sprintf("%s: %v", ErrInvalidCertificate.Error(), e.Err)
}

// Unwrap returns the sentinel and the parser's error.
func (e *ErrCertificateParse) Unwrap() []error { return []error{ErrInvalidCertificate, e.Err} }

// ErrCertParseIndex represents a certificate parsing error at a specific index in a chain.
type ErrCertParseIndex struct {
	Index int
	Err   error
}

// Error returns the error message.
func (e *ErrCertParseIndex) Error() string {
	return fmt.Sprintf("failed to parse certificate at index %d: %v", e.Index, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrCertParseIndex) Unwrap() error { return e.Err }

// ErrUnsupportedKeyType represents an unknown key type string.
type ErrUnsupportedKeyType struct {
	KeyType string
}

// Error returns the error message.
func (e *ErrUnsupportedKeyType) Error() string {
	return fmt.Sprintf("unknown key type: %s", e.KeyType)
}

// ErrUnsupportedAlgorithm represents an unknown algorithm string.
type ErrUnsupportedAlgorithm struct {
	Algorithm string
}

// Error returns the error message.
func (e *ErrUnsupportedAlgorithm) Error() string {
	return fmt.Sprintf("unknown algorithm: %s", e.Algorithm)
}

// ErrUnsupportedECDSACurve represents an unknown ECDSA curve.
type ErrUnsupportedECDSACurve struct {
	Algorithm string
}

// Error returns the error message.
func (e *ErrUnsupportedECDSACurve) Error() string {
	return fmt.Sprintf("unknown ECDSA curve in algorithm: %s", e.Algorithm)
}

// ErrUnsupportedPrivateKeyType represents an unsupported private key type.
type ErrUnsupportedPrivateKeyType struct {
	KeyType string
}

// Error returns the error message.
func (e *ErrUnsupportedPrivateKeyType) Error() string {
	return fmt.Sprintf("unsupported private key type: %s", e.KeyType)
}

// ErrPublicKeyExtraction represents a failure to extract the public key from a generated key.
type ErrPublicKeyExtraction struct {
	Algorithm string
}

// Error returns the error message.
func (e *ErrPublicKeyExtraction) Error() string {
	return fmt.Sprintf("failed to extract public key from generated %s key", e.Algorithm)
}

// ErrMalformedPublicKey reports a public key wrapper that holds no key.
type ErrMalformedPublicKey struct {
	KeyType string
}

// Error returns the error message.
func (e *ErrMalformedPublicKey) Error() string {
	return fmt.Sprintf("keystore: %s holds no public key", e.KeyType)
}

// ErrOTASignatureEncoding reports a board-key ECDSA signature that does not
// convert to the RFC 9053 §2.1 fixed-width r || s OTA_AUTH encoding
// (ruling 136). It matches ErrInvalidSignature under errors.Is.
type ErrOTASignatureEncoding struct {
	Reason string
}

// Error returns the error message.
func (e *ErrOTASignatureEncoding) Error() string {
	return "keystore: OTA image signature: " + e.Reason
}

// Unwrap returns ErrInvalidSignature.
func (e *ErrOTASignatureEncoding) Unwrap() error { return ErrInvalidSignature }

// ErrCopyKeyBackend represents an error resolving a source or destination backend during key copy.
type ErrCopyKeyBackend struct {
	Role string
	Err  error
}

// Error returns the error message.
func (e *ErrCopyKeyBackend) Error() string {
	return fmt.Sprintf("%s backend: %v", e.Role, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrCopyKeyBackend) Unwrap() error { return e.Err }

// ErrUnsupportedPublicKeyAlgorithm represents an unsupported x509.PublicKeyAlgorithm value.
type ErrUnsupportedPublicKeyAlgorithm struct {
	Algorithm fmt.Stringer
}

// Error returns the error message.
func (e *ErrUnsupportedPublicKeyAlgorithm) Error() string {
	return fmt.Sprintf("%s: %v", ErrUnsupportedKeyAlgorithm.Error(), e.Algorithm)
}

// Unwrap returns the sentinel error for errors.Is compatibility.
func (e *ErrUnsupportedPublicKeyAlgorithm) Unwrap() error { return ErrUnsupportedKeyAlgorithm }

// ErrUnsealBackendNotFound represents a failure to find a backend matching sealed data's backend type.
type ErrUnsealBackendNotFound struct {
	BackendType types.BackendType
}

// Error returns the error message.
func (e *ErrUnsealBackendNotFound) Error() string {
	return fmt.Sprintf("%s: no backend found for type %s", ErrBackendNotFound.Error(), e.BackendType)
}

// Unwrap returns the underlying sentinel error.
func (e *ErrUnsealBackendNotFound) Unwrap() error { return ErrBackendNotFound }

// ErrImportExportOperation represents a specific import/export operation error.
type ErrImportExportOperation struct {
	Operation string
	Err       error
}

// Error returns the error message.
func (e *ErrImportExportOperation) Error() string {
	return fmt.Sprintf("failed to %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *ErrImportExportOperation) Unwrap() error { return e.Err }

// ErrMockKeyNotFound represents a key not found error in mock keystores.
type ErrMockKeyNotFound struct {
	KeyID string
}

// Error returns the error message.
func (e *ErrMockKeyNotFound) Error() string {
	return fmt.Sprintf("%s: %s", ErrKeyNotFound.Error(), e.KeyID)
}

// Unwrap returns the underlying sentinel error.
func (e *ErrMockKeyNotFound) Unwrap() error { return ErrKeyNotFound }

// ErrMockCertNotFound represents a certificate not found error in mock keystores.
type ErrMockCertNotFound struct {
	KeyID string
}

// Error returns the error message.
func (e *ErrMockCertNotFound) Error() string {
	return fmt.Sprintf("%s: %s", ErrCertNotFound.Error(), e.KeyID)
}

// Unwrap returns the underlying sentinel error.
func (e *ErrMockCertNotFound) Unwrap() error { return ErrCertNotFound }

// ErrMockCertChainNotFound represents a certificate chain not found error in mock keystores.
type ErrMockCertChainNotFound struct {
	KeyID string
}

// Error returns the error message.
func (e *ErrMockCertChainNotFound) Error() string {
	return fmt.Sprintf("%s: %s", ErrCertChainNotFound.Error(), e.KeyID)
}

// Unwrap returns the underlying sentinel error.
func (e *ErrMockCertChainNotFound) Unwrap() error { return ErrCertChainNotFound }

// ========================================================================
// Cluster Errors
// ========================================================================

// ErrNotLeader is the canonical xkms representation of a write that reached a
// Raft FOLLOWER in a clustered deployment. go-qrdb surfaces a
// transport.NotLeaderError (or service.NotLeaderError) from the embedded
// client write path; AsNotLeader translates it into this typed error, which
// the REST/gRPC/QUIC transports map to a clear "retry on the leader" response.
//
// In a non-clustered (standalone) node the qrdb write path never produces a
// not-leader condition, so this error is never constructed there. The error
// handling itself is not build-tag gated.
type ErrNotLeader struct {
	// ShardID is the Raft shard (group) the write targeted.
	ShardID uint64

	// LeaderID is the replica ID of the current leader, or 0 if unknown.
	LeaderID uint64

	// LeaderAddress is the leader's advertised Raft address, or empty if
	// unknown. It identifies the leader on the consensus plane and is NOT
	// dialable as an xkms API endpoint; LeaderAPIAddress is.
	LeaderAddress string

	// LeaderAPIAddress is the address a client should dial to reach the leader
	// over the SAME API protocol the failed request used. It is resolved from
	// the cluster registry, where every replica publishes its client-facing
	// endpoints from its own configuration.
	//
	// It is empty when the leader advertises no endpoint for that protocol —
	// the replica predates API advertisement, its operator configured no
	// advertise host, or it does not serve that protocol. Callers must treat an
	// empty value as "unknown" and fall back to surfacing the Raft coordinates
	// as a hint, which is the pre-advertisement behavior.
	LeaderAPIAddress string
}

// Error returns a human-readable description of the not-leader condition.
func (e *ErrNotLeader) Error() string {
	if e.LeaderID == 0 {
		return fmt.Sprintf("keystore: not leader for shard %d, leader unknown", e.ShardID)
	}
	if e.LeaderAPIAddress != "" {
		return fmt.Sprintf("keystore: not leader for shard %d, leader is replica %d at %s (api %s)",
			e.ShardID, e.LeaderID, e.LeaderAddress, e.LeaderAPIAddress)
	}
	return fmt.Sprintf("keystore: not leader for shard %d, leader is replica %d at %s",
		e.ShardID, e.LeaderID, e.LeaderAddress)
}

// AsNotLeader inspects err for a go-qrdb not-leader condition on the write path
// and, if present, returns the equivalent xkms-typed ErrNotLeader. It matches
// the transport-layer NotLeaderError that the embedded qrdb client surfaces.
// The boolean reports whether a not-leader condition was found.
//
// The returned error carries only the consensus-plane coordinates qrdb reports.
// A transport that knows which API protocol it speaks enriches the result with
// the leader's dialable API address via ClusterLeaderEndpoint before writing the
// redirect, because only the transport knows its own protocol.
func AsNotLeader(err error) (*ErrNotLeader, bool) {
	if err == nil {
		return nil, false
	}
	var nl *qrdbtransport.NotLeaderError
	if errors.As(err, &nl) {
		return &ErrNotLeader{
			ShardID:       nl.ShardID,
			LeaderID:      nl.LeaderID,
			LeaderAddress: nl.LeaderAddress,
		}, true
	}
	return nil, false
}

// ClusterLeaderEndpointError is returned when the leader's dialable API address
// for a protocol cannot be resolved. It is advisory: a transport that fails to
// resolve an endpoint still returns the not-leader redirect with the Raft
// coordinates, which is the pre-advertisement behavior.
type ClusterLeaderEndpointError struct {
	ShardID  uint64
	Protocol string
	Err      error
}

func (e *ClusterLeaderEndpointError) Error() string {
	return fmt.Sprintf("keystore: failed to resolve %s leader endpoint for shard %d: %v",
		e.Protocol, e.ShardID, e.Err)
}

func (e *ClusterLeaderEndpointError) Unwrap() error { return e.Err }

// TenantRecordError is returned when a tenant's CA record cannot be created,
// read or removed during the tenant's lifecycle (TenantRecords).
type TenantRecordError struct {
	Op       string
	TenantID string
	Err      error
}

// Error implements the error interface.
func (e *TenantRecordError) Error() string {
	return "keystore: " + e.Op + " " + e.TenantID + ": " + e.Err.Error()
}

// Unwrap returns the cause.
func (e *TenantRecordError) Unwrap() error { return e.Err }

// TenantDeletedError is returned for a tenant whose CA record marks it
// deleted. It unwraps to qrdbsdk.ErrTenantMissing, so a soft-deleted tenant
// reads exactly as an absent one.
type TenantDeletedError struct {
	TenantID string
}

// Error implements the error interface.
func (e *TenantDeletedError) Error() string { return qrdbsdk.ErrTenantMissing.Error() }

// Unwrap returns qrdbsdk.ErrTenantMissing.
func (e *TenantDeletedError) Unwrap() error { return qrdbsdk.ErrTenantMissing }

// TenantInvalidStatusError is returned when a tenant list filter names a
// status go-qrdb does not know. Value is the refused status.
type TenantInvalidStatusError struct {
	Value string
}

// Error names the refused status and the statuses go-qrdb carries.
func (e *TenantInvalidStatusError) Error() string {
	return fmt.Sprintf("keystore: invalid tenant status %q; allowed: %s, %s, %s",
		e.Value, qrdbsdk.TenantStatusActive, qrdbsdk.TenantStatusSuspended, qrdbsdk.TenantStatusDisabled)
}

// Unwrap returns ErrTenantStatusInvalid.
func (e *TenantInvalidStatusError) Unwrap() error {
	return ErrTenantStatusInvalid
}

// PIVRekeyError is returned when a slot's previous key cannot be listed or
// removed before the slot is re-keyed.
type PIVRekeyError struct {
	CN  string
	Err error
}

// Error implements the error interface.
func (e *PIVRekeyError) Error() string {
	return "piv: re-key " + e.CN + ": replace the slot's previous key: " + e.Err.Error()
}

// Unwrap returns the cause.
func (e *PIVRekeyError) Unwrap() error { return e.Err }
