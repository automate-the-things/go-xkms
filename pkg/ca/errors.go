// Package ca provides error definitions for the TrustedCA certificate authority.
//
// All errors are defined as sentinel variables for consistent error checking
// using errors.Is(). Error messages follow Go conventions: lowercase without
// punctuation.
package ca

import (
	"errors"
	"io/fs"

	"github.com/jeremyhahn/go-xkms/pkg/certsubject"
)

// Initialization errors indicate issues with CA lifecycle management.
var (
	// ErrNotInitialized indicates the CA has not been initialized.
	ErrNotInitialized = errors.New("ca: not initialized")

	// ErrAlreadyInitialized indicates the CA has already been initialized.
	ErrAlreadyInitialized = errors.New("ca: already initialized")

	// ErrCAIncomplete is returned by Load when the store holds only part of
	// the configured CA: the root certificate is stored but a later part
	// (the root key, an intermediate certificate or an intermediate key) is
	// missing, or the root certificate is missing while another configured
	// certificate is stored. The accompanying detail names the missing part.
	// It never satisfies errors.Is(_, ErrCertificateNotFound): a partly
	// stored CA is not an empty store, and Init must not run over it.
	ErrCAIncomplete = errors.New("ca: the stored certificate authority is incomplete")

	// ErrCAStateExists is returned by Init when the store already holds a
	// certificate of a configured identity (the root or any intermediate) or
	// the root key. Init checks this before it writes anything, so it never
	// creates a root over existing state. The accompanying detail names what
	// is stored.
	ErrCAStateExists = errors.New("ca: certificate authority state is already stored")

	// ErrAwaitingIssuedCA is returned by Init and Load of a CA under an
	// offline root (Identity.CertificateFile) while a child of the root
	// still waits for the certificate the offline root signs, and joined
	// with ErrNotInitialized by every operation that needs a working CA.
	// It is a state, not a failed start: OfflineSigningRequests gives the
	// requests and ImportIssuedCA takes the signed certificates.
	ErrAwaitingIssuedCA = errors.New("ca: waiting for the certificates the offline root issues")

	// ErrNotOfflineRoot is returned by OfflineSigningRequests and
	// ImportIssuedCA on a CA whose root key is on this node.
	ErrNotOfflineRoot = errors.New("ca: the root is not an offline root")

	// ErrIssuedCARefused is returned by ImportIssuedCA when the certificate
	// is not one the CA waits for: another key, another root, not a CA, a
	// path length longer than the identity's, or outside its validity. The
	// accompanying detail names the reason. Nothing is stored.
	ErrIssuedCARefused = errors.New("ca: issued CA certificate refused")

	// ErrOfflineRootCertificate is returned by Init when the offline root's
	// certificate file cannot be read or is not a self-signed CA
	// certificate for the root identity.
	ErrOfflineRootCertificate = errors.New("ca: offline root certificate is not usable")
)

// CSR errors indicate issues with certificate signing requests.
var (
	// ErrInvalidCSR indicates the CSR is malformed or invalid.
	ErrInvalidCSR = errors.New("ca: invalid certificate signing request")

	// ErrCSRGenerationFailed indicates CSR creation failed.
	ErrCSRGenerationFailed = errors.New("ca: csr generation failed")
)

// SubjectAltName errors indicate issues decoding a GeneralNames extension by
// hand. crypto/x509 parses dNSName, iPAddress, rfc822Name and
// uniformResourceIdentifier GeneralNames but silently discards otherName, so
// recovering an RFC 4043 permanentIdentifier or RFC 4108 hardwareModuleName
// from a request or certificate requires decoding the extension directly.
var (
	// ErrSANDecoding indicates a subjectAltName extension's GeneralNames
	// SEQUENCE, or one of its otherName entries, could not be ASN.1 decoded.
	ErrSANDecoding = errors.New("ca: subjectAltName decoding failed")
)

// Certificate errors indicate issues with certificate operations.
var (
	// ErrInvalidCertificate indicates the certificate is malformed or invalid.
	ErrInvalidCertificate = errors.New("ca: invalid certificate")

	// ErrCertificateNotFound indicates the requested certificate does not exist.
	ErrCertificateNotFound = errors.New("ca: certificate not found")

	// ErrCertificateExpired indicates the certificate has expired.
	ErrCertificateExpired = errors.New("ca: certificate expired")

	// ErrCertificateNotYetValid indicates the certificate is not yet valid.
	// The current time is before the certificate's NotBefore time.
	ErrCertificateNotYetValid = errors.New("ca: certificate not yet valid")

	// ErrCertificateAlreadyExists indicates a certificate with the same
	// identifier already exists.
	ErrCertificateAlreadyExists = errors.New("ca: certificate already exists")

	// ErrCertificateEncoding indicates a certificate could not be PEM
	// encoded into a bundle.
	ErrCertificateEncoding = errors.New("ca: certificate pem encoding failed")
)

// Signing errors indicate issues with cryptographic signing operations.
var (
	// ErrSigningFailed indicates the signing operation failed.
	ErrSigningFailed = errors.New("ca: signing failed")

	// ErrInvalidSignature indicates the signature verification failed.
	ErrInvalidSignature = errors.New("ca: invalid signature")

	// ErrInvalidIssuer indicates that a signer was supplied for a signing
	// operation but no accompanying issuer certificate was provided. The
	// issuer cert is required so the issued certificate's Issuer and
	// AuthorityKeyIdentifier fields can be populated.
	ErrInvalidIssuer = errors.New("ca: signer provided without issuer certificate")
)

// Revocation errors indicate issues with certificate revocation.
var (
	// ErrCertificateRevoked indicates the certificate has been revoked.
	ErrCertificateRevoked = errors.New("ca: certificate revoked")

	// ErrCRLNotFound indicates the certificate revocation list was not found.
	ErrCRLNotFound = errors.New("ca: crl not found")

	// ErrCRLGenerationFailed indicates CRL creation failed.
	ErrCRLGenerationFailed = errors.New("ca: crl generation failed")

	// ErrAlreadyRevoked indicates the certificate is already revoked.
	// recordRevocation (go-xkms#1131) returns it wrapped in *errs.Detail,
	// naming the original revocation's time and reason, whenever the
	// existing record was readable; errors.Is still matches the wrapped
	// form.
	ErrAlreadyRevoked = errors.New("ca: certificate already revoked")

	// ErrRevocationLogPending reports a revocation whose transparency-log append another completer still holds; retry later.
	ErrRevocationLogPending = errors.New("ca: revocation transparency-log append pending")

	// ErrRevocationRecordCorrupt indicates a persisted revocation record
	// could not be decoded, or decoded to a serial that does not match the
	// key it is stored under. Every reader of revocation state fails closed
	// on it: a record that cannot be read is never treated as "not
	// revoked", because that would silently un-revoke the certificate.
	ErrRevocationRecordCorrupt = errors.New("ca: corrupt revocation record")
)

// Chain errors indicate issues with certificate chain validation.
var (
	// ErrInvalidCertificateChain indicates the certificate chain is invalid.
	ErrInvalidCertificateChain = errors.New("ca: invalid certificate chain")

	// ErrRootNotFound indicates the root certificate was not found.
	ErrRootNotFound = errors.New("ca: root certificate not found")

	// ErrIntermediateNotFound indicates an intermediate certificate was not found.
	ErrIntermediateNotFound = errors.New("ca: intermediate certificate not found")
)

// Config errors indicate issues with CA configuration.
var (
	// ErrInvalidConfig indicates the configuration is invalid.
	ErrInvalidConfig = errors.New("ca: invalid configuration")

	// ErrInvalidKeyAlgorithm indicates an unsupported key algorithm was specified.
	ErrInvalidKeyAlgorithm = errors.New("ca: invalid key algorithm")

	// ErrPublicKeyRequired indicates a certificate was requested for a key
	// without naming the key's public half.
	ErrPublicKeyRequired = errors.New("ca: public key required")

	// ErrInvalidStoreType indicates an unsupported store type was specified.
	ErrInvalidStoreType = errors.New("ca: invalid store type")

	// ErrNoKeysConfigured indicates no keys are configured for an identity.
	ErrNoKeysConfigured = errors.New("ca: no keys configured for identity")

	// ErrKeyPasswordRequired is returned when a CA key would be generated without
	// a password but RequireKeyPassword is true on the configuration. Set a
	// password on the KeyConfig (or the identity-level Keystores.Software.Password)
	// or set RequireKeyPassword to false to permit plaintext key storage.
	ErrKeyPasswordRequired = errors.New("ca: key password required (RequireKeyPassword=true)")

	// ErrCAKeyChanged indicates a password-scoped CA signer's per-Sign key
	// lookup resolved a key other than the one the signer was created for.
	ErrCAKeyChanged = errors.New("ca: CA key changed since the signer was created")

	// ErrKeyRetrievalFailed indicates the configured backend returned an
	// error other than "key not found" (errors.Is(err, backend.ErrKeyNotFound))
	// while getOrGenerateCAKey checked whether a CA key already exists.
	// getOrGenerateCAKey fails closed on this rather than falling through to
	// generation: a TPM transient fault, a PKCS#11 login failure, cloud KMS
	// throttling, or any other I/O error must never be treated as "no key
	// yet", because doing so would silently generate and persist a
	// replacement for a hardware-backed signing key the backend merely
	// failed to reach.
	ErrKeyRetrievalFailed = errors.New("ca: key retrieval failed")
)

// Storage errors indicate issues with key and certificate storage.
var (
	// ErrKeyStoreRequired indicates a key store must be configured.
	ErrKeyStoreRequired = errors.New("ca: key store required")

	// ErrCertStoreRequired indicates a certificate store must be configured.
	ErrCertStoreRequired = errors.New("ca: certificate store required")

	// ErrObjectStoreRequired indicates an object store must be configured for
	// the invoked operation. CA-adjacent features like cross-signing, AIA
	// trust-chain caching, and attestation evidence persistence require a
	// blob-style store that CertStore's CN-keyed model cannot serve.
	ErrObjectStoreRequired = errors.New("ca: object store required")

	// ErrObjectNotFound indicates the object store holds no blob under the
	// requested key.
	ErrObjectNotFound = errors.New("ca: object not found")

	// ErrRevocationStoreRequired indicates a durable revocation store
	// (Params.RevocationStore) must be configured. Revocation state and the
	// derived CRL artifact are always persisted through RevocationStore; there
	// is no fallback to the object store or to in-memory-only tracking.
	ErrRevocationStoreRequired = errors.New("ca: revocation store required")

	// ErrBackendForStoreRequired indicates Params.BackendForStore (or
	// MultiIdentityParams.BackendForStore) must be supplied. Every CA key is
	// routed to its backend by StoreType through the per-instance keystoreMap
	// built from BackendForStore; there is no fallback to a single shared
	// KeyStore for every StoreType.
	ErrBackendForStoreRequired = errors.New("ca: BackendForStore is required")

	// ErrStorageError indicates a storage operation failed.
	ErrStorageError = errors.New("ca: storage operation failed")
)

// PKI fetch errors indicate a refused or failed download of a certificate or
// CRL named by another certificate's AIA or CRL distribution point extension.
// Those URLs are chosen by whoever issued the certificate, so every fetch is
// treated as attacker-directed.
var (
	// ErrPKIFetchRefused indicates the URL was not fetched: its scheme is not
	// http or https, it resolves to a loopback, private, link-local or
	// otherwise non-public address, or it redirected too many times.
	ErrPKIFetchRefused = errors.New("ca: pki object fetch refused")

	// ErrPKIFetchTooLarge indicates the response body exceeded the size
	// limit for the object being fetched.
	ErrPKIFetchTooLarge = errors.New("ca: pki object response too large")

	// ErrAIALoop indicates an AIA walk fetched a certificate it had already
	// visited, so following it would never terminate.
	ErrAIALoop = errors.New("ca: aia chain loops")

	// ErrAIADepthExceeded indicates an AIA walk reached maxAIADepth issuers
	// without arriving at a self-signed certificate.
	ErrAIADepthExceeded = errors.New("ca: aia chain too deep")

	// ErrAIAIssuerSignatureInvalid indicates a certificate fetched from an
	// AIA URL did not sign the certificate that named it, so it is not that
	// certificate's issuer and is never imported.
	ErrAIAIssuerSignatureInvalid = errors.New("ca: aia certificate did not sign the child certificate")

	// ErrTargetCertStoreRequired indicates ImportIssuingCAsInto was given no
	// certificate store. A tenant-scoped import never falls back to the CA's
	// shared stores.
	ErrTargetCertStoreRequired = errors.New("ca: aia import requires a target certificate store")
)

// Serial number errors indicate issues with certificate serial generation.
var (
	// ErrSerialGenerationFailed indicates serial number generation failed.
	ErrSerialGenerationFailed = errors.New("ca: serial number generation failed")

	// ErrSerialCollision indicates a serial number collision was detected.
	ErrSerialCollision = errors.New("ca: serial number collision")

	// ErrInvalidSerial indicates a caller-supplied serial number that is not
	// a positive integer of at most 20 octets (RFC 5280 §4.1.2.2).
	ErrInvalidSerial = errors.New("ca: invalid serial number")

	// ErrSerialNotReserved indicates a caller-supplied serial number this CA
	// did not reserve with ReserveSerial.
	ErrSerialNotReserved = errors.New("ca: serial number not reserved")
)

// Pre-signing lint errors (CA/Browser Forum Baseline Requirements §4.3.1.2).
var (
	// ErrLintKey indicates the CA could not generate the throwaway key that
	// signs the lint certificate.
	ErrLintKey = errors.New("ca: lint key generation failed")

	// ErrLintFailed indicates the linter refused the to-be-signed
	// certificate; the CA did not sign it.
	ErrLintFailed = errors.New("ca: certificate lint failed")
)

// Profile errors indicate issues with certificate profiles.
var (
	// ErrProfileNotFound indicates the requested profile does not exist.
	ErrProfileNotFound = errors.New("ca: profile not found")

	// ErrInvalidProfile indicates the profile configuration is invalid.
	ErrInvalidProfile = errors.New("ca: invalid profile")
)

// TLS errors indicate issues with TLS configuration.
var (
	// ErrTLSConfigFailed indicates TLS configuration creation failed.
	ErrTLSConfigFailed = errors.New("ca: tls configuration failed")

	// ErrInvalidTLSOptions indicates invalid TLS options were specified.
	ErrInvalidTLSOptions = errors.New("ca: invalid tls options")

	// ErrKeyNotFound indicates the private key was not found.
	ErrKeyNotFound = errors.New("ca: private key not found")

	// ErrKeyCertMismatch indicates the private key does not match the certificate.
	ErrKeyCertMismatch = errors.New("ca: private key does not match certificate")

	// ErrInvalidKeyAttributes indicates a caller passed nil or incomplete
	// KeyAttributes to an operation that requires a fully resolved key
	// identity, such as recordIssuedKey.
	ErrInvalidKeyAttributes = errors.New("ca: invalid key attributes")

	// ErrInvalidPEM indicates the PEM data is malformed or invalid.
	ErrInvalidPEM = errors.New("ca: invalid pem data")

	// ErrPeerVerificationFailed indicates peer certificate verification failed.
	ErrPeerVerificationFailed = errors.New("ca: peer certificate verification failed")
)

// Algorithm security errors indicate issues with algorithm strength.
var (
	// ErrWeakSignatureAlgorithm indicates a non-anchor certificate in the chain
	// uses a signature algorithm below the minimum strength threshold
	// (SHA-256 or stronger).  The algorithm name and certificate subject are
	// included in the ErrWeakSignatureAlgorithmDetail type returned by
	// VerifyChainAlgorithms.
	ErrWeakSignatureAlgorithm = errors.New("ca: weak signature algorithm")
)

// ErrWeakSignatureAlgorithmDetail carries the offending algorithm name and
// certificate subject for an ErrWeakSignatureAlgorithm failure.
type ErrWeakSignatureAlgorithmDetail struct {
	// Algorithm is the human-readable name of the offending algorithm.
	Algorithm string

	// Subject is the subject DN of the certificate that used it.
	Subject string
}

// Error implements the error interface.
func (e *ErrWeakSignatureAlgorithmDetail) Error() string {
	return "ca: weak signature algorithm " + e.Algorithm + " in certificate " + e.Subject
}

// Unwrap returns ErrWeakSignatureAlgorithm so that errors.Is works.
func (e *ErrWeakSignatureAlgorithmDetail) Unwrap() error {
	return ErrWeakSignatureAlgorithm
}

// profileRefusedError is the refusal of a profile the CA never issues through
// generic issuance. It matches fs.ErrPermission, so pkg/xkms, which this
// package imports and which therefore cannot name the refusals, tells one from
// a profile name that merely does not resolve.
type profileRefusedError struct {
	msg string
}

// Error implements the error interface.
func (e *profileRefusedError) Error() string { return e.msg }

// Is reports whether target is fs.ErrPermission.
func (e *profileRefusedError) Is(target error) bool { return target == fs.ErrPermission }

// ErrIdentityNotFound indicates no configured CA identity matches the
// requested common name.
type ErrIdentityNotFound struct {
	// CommonName is the identity common name that was requested.
	CommonName string
}

// Error implements the error interface.
func (e *ErrIdentityNotFound) Error() string {
	return "ca: no configured identity with common name " + e.CommonName
}

// ErrUnknownParentCA indicates an intermediate identity references a
// ParentCA common name that is not the root and not an earlier intermediate
// in the Identity list.
type ErrUnknownParentCA struct {
	// Identity is the common name of the identity with the bad reference.
	Identity string

	// ParentCA is the unresolvable parent common name it referenced.
	ParentCA string
}

// Error implements the error interface.
func (e *ErrUnknownParentCA) Error() string {
	return "ca: identity " + e.Identity + " references unknown parent CA " + e.ParentCA +
		" (parent-ca must name the root or an earlier identity in the list)"
}

// Validation errors indicate issues with request validation.
var (
	// ErrSubjectCommonNameRequired indicates the subject common name is missing.
	ErrSubjectCommonNameRequired = errors.New("ca: subject common name required")

	// ErrInvalidValidityPeriod indicates the validity period is invalid.
	ErrInvalidValidityPeriod = errors.New("ca: invalid validity period")

	// ErrInvalidPathLength indicates the path length constraint is invalid.
	ErrInvalidPathLength = errors.New("ca: invalid path length")
)

// TCG enrollment errors indicate issues with TCG Trusted Computing operations.
var (
	// ErrTPMNotConfigured indicates SetTPM has not been called before enrollment.
	ErrTPMNotConfigured = errors.New("ca: tpm not configured for enrollment")

	// ErrTCGCSRVerificationFailed indicates the TCG-CSR-IDEVID verification failed.
	ErrTCGCSRVerificationFailed = errors.New("ca: tcg-csr-idevid verification failed")

	// ErrTCGMakeCredentialFailed indicates MakeCredentialWithExternalEK failed.
	ErrTCGMakeCredentialFailed = errors.New("ca: make credential failed")

	// ErrTCGMissingEKCert indicates the EK certificate is missing from the CSR.
	ErrTCGMissingEKCert = errors.New("ca: missing ek certificate in csr")

	// ErrTCGInvalidEKCert indicates the EK certificate could not be parsed.
	ErrTCGInvalidEKCert = errors.New("ca: invalid ek certificate")

	// ErrTCGExtensionEncoding indicates a TCG extension could not be ASN.1 encoded.
	ErrTCGExtensionEncoding = errors.New("ca: tcg extension encoding failed")

	// ErrTCGExtensionParsing indicates a TCG extension could not be ASN.1 decoded.
	ErrTCGExtensionParsing = errors.New("ca: tcg extension parsing failed")

	// ErrTCGTenantIDEmpty indicates an empty tenant ID was provided.
	ErrTCGTenantIDEmpty = errors.New("ca: tenant id must not be empty")

	// ErrTenantRequired indicates a certificate request that names no tenant.
	// Every certificate the CA issues carries its tenant as the subject's
	// first organizational unit; the system tenant's own certificates name
	// qrdbsdk.SystemTenantID.
	ErrTenantRequired = certsubject.ErrTenantRequired

	// ErrTCGNetworkZoneEmpty indicates an empty network zone was provided.
	ErrTCGNetworkZoneEmpty = errors.New("ca: network zone must not be empty")

	// ErrTCGInvalidPublicKey indicates the public key is nil or unsupported.
	ErrTCGInvalidPublicKey = errors.New("ca: invalid public key for tcg certificate")

	// ErrTCGInvalidIssuer indicates a signer was provided without an issuer cert.
	ErrTCGInvalidIssuer = errors.New("ca: signer provided without issuer certificate")

	// ErrEndorsementIssuerEKOnly indicates a certificate other than an EK
	// certificate (TLS, AK, IAK, IDevID, code signing, a CA) was to be signed
	// by the TPM endorsement intermediate, which issues EK certificates only.
	ErrEndorsementIssuerEKOnly = errors.New("ca: the tpm endorsement intermediate issues EK certificates only")

	// ErrEndorsementIssuerNotConfigured indicates an EK certificate was
	// requested from a CA whose hierarchy has no TPM endorsement
	// intermediate. EK issuance never falls back to the TLS issuer.
	ErrEndorsementIssuerNotConfigured = errors.New("ca: no tpm endorsement intermediate is configured")

	// ErrEndorsementIssuerInvalid indicates the TPM endorsement
	// intermediate's certificate is not one the root issued for its key as
	// an EK-only CA at path length 0: a replaced or altered record.
	ErrEndorsementIssuerInvalid = errors.New("ca: the tpm endorsement intermediate certificate is invalid")

	// ErrEndorsementIssuerPurpose indicates a signer supplied for EK
	// issuance is not a TPM endorsement intermediate, or its key does not
	// match its certificate.
	ErrEndorsementIssuerPurpose = errors.New("ca: the issuer is not a tpm endorsement intermediate")

	// ErrProfileExtensionOverride indicates a request's extra extensions
	// replace an extension its profile owns (basic constraints, key usage,
	// extended key usage) under an EK-only issuer.
	ErrProfileExtensionOverride = errors.New("ca: extra extensions cannot override a profile-owned extension")

	// ErrTCGCertIssuanceFailed indicates TCG certificate creation failed.
	ErrTCGCertIssuanceFailed = errors.New("ca: tcg certificate issuance failed")

	// ErrTCGIAKKeyExtraction indicates the IAK public key could not be extracted.
	ErrTCGIAKKeyExtraction = errors.New("ca: failed to extract iak public key")

	// ErrTCGCSRUnmarshalFailed indicates the packed CSR could not be unmarshaled.
	ErrTCGCSRUnmarshalFailed = errors.New("ca: failed to unmarshal tcg-csr-idevid")

	// ErrTCGEKManufacturerUnknown indicates the TCG TPM manufacturer code
	// cannot be determined for the endorsement key.
	//
	// TCG DevID v1 r12 §8.1 makes the manufacturer code the first component of
	// the hwSerialNum that identifies the TPM inside subjectAltName, and the
	// extension is a SHALL. Issuing without it would put a name in the
	// certificate that does not identify the TPM it claims to.
	ErrTCGEKManufacturerUnknown = errors.New("ca: tcg tpm manufacturer code unknown")

	// ErrTCGEKTPMIdentityRequired indicates an EK certificate request that
	// does not name the TPM's manufacturer, model and firmware version, which
	// TCG EK Credential Profile v2.7 §3.2.9 makes mandatory in the EK
	// certificate's subjectAltName.
	ErrTCGEKTPMIdentityRequired = errors.New("ca: tcg ek certificate requires the tpm manufacturer, model and firmware version")

	// ErrTCGEKTPMSpecificationRequired indicates an EK certificate request
	// without the TPM specification (family, level, revision) the TPM
	// implements. The CA records the request's value and never defaults it.
	ErrTCGEKTPMSpecificationRequired = errors.New("ca: tcg ek certificate requires the tpm specification")

	// ErrTCGInvalidManufacturerCode indicates a TCG TPM manufacturer code is
	// not in the form tcg-at-tpmManufacturer carries: "id:" followed by the
	// 32-bit TPM_PT_MANUFACTURER value as eight uppercase hexadecimal digits.
	ErrTCGInvalidManufacturerCode = errors.New("ca: invalid tcg tpm manufacturer code")

	// ErrTCGMandatoryExtension indicates an extension TCG DevID v1 r12 §8.1
	// requires could not be built, so no certificate was issued.
	//
	// A DevID certificate missing its subjectAltName says nothing about which
	// TPM holds the key; a relying party reading it would conclude only that
	// the CA had verified less than it did. Issuance refuses instead.
	ErrTCGMandatoryExtension = errors.New("ca: mandatory tcg certificate extension could not be built")

	// ErrTCGDuplicateExtension indicates a request extension carries the OID
	// of an extension the CA writes itself. Issuance refuses rather than put
	// two values under one OID in the certificate.
	ErrTCGDuplicateExtension = errors.New("ca: request extension duplicates a tcg certificate extension")

	// ErrTCGEKCertUntrusted indicates the endorsement key certificate could
	// not be chained to a configured TPM-manufacturer trust anchor, or does
	// not carry the tcg-kp-EKCertificate extended key usage (or the
	// anyExtendedKeyUsage purpose that subsumes it).
	//
	// TPM 2.0 Keys for Device Identity and Attestation v1.10r9 §6.1.2 step 5b
	// and §6.2.2 step 4b make this a SHALL before the CA issues an IAK or
	// IDevID: TPM2_ActivateCredential proves the requester holds the EK
	// private key, not that the EK belongs to a genuine TPM. A CA with no EK
	// trust anchors configured returns this error for every request rather
	// than skipping the check.
	ErrTCGEKCertUntrusted = errors.New("ca: endorsement key certificate is not chained to a trusted tpm manufacturer root")

	// ErrTCGLAKEvidenceRequired indicates IssueLAKCertificate was called with
	// no LAKCertificationEvidence, or evidence missing the IAK certificate the
	// TPM2_Certify evidence must be verified against (go-xkms#715).
	ErrTCGLAKEvidenceRequired = errors.New("ca: LAK certification evidence requires the IAK certificate")

	// ErrTCGIAKUntrusted indicates the IAK certificate presented as part of a
	// LAK certification request does not chain to the certificate about to
	// sign the LAK -- this CA's own issuing certificate, or the tenant's
	// issuer certificate in multi-tenant mode -- or is outside its validity
	// period. TCG TPM 2.0 Keys for Device Identity and Attestation v1.10 r9
	// §5.3/§6.3 requires the LAK's TPM2_Certify evidence to be verifiable
	// against a trusted IAK before the Owner issues the LAK certificate.
	ErrTCGIAKUntrusted = errors.New("ca: IAK certificate is not chained to a trusted root")

	// ErrTCGLAKDeviceAttributesRequired indicates the request is missing one
	// of the TPM manufacturer, model or firmware version attributes WebAuthn
	// Level 2 §8.3.1 requirement 3 requires in the LAK certificate's critical
	// subjectAltName directoryName.
	ErrTCGLAKDeviceAttributesRequired = errors.New("ca: LAK certificate request requires the TPM manufacturer, model and firmware version")

	// ErrTCGEnrollmentNotFound is returned when an enrollment completion
	// names no pending enrollment: the id is unknown, belongs to another
	// tenant, or was already used (each enrollment completes at most once).
	ErrTCGEnrollmentNotFound = errors.New("ca: tcg enrollment not found or already completed")

	// ErrTCGEnrollmentExpired is returned when an enrollment completion
	// arrives after the pending enrollment's deadline.
	ErrTCGEnrollmentExpired = errors.New("ca: tcg enrollment expired")

	// ErrTCGActivationSecretMismatch is returned when the secret a device
	// presents is not the one TPM2_MakeCredential bound to its EK: the
	// device did not prove possession of the EK.
	ErrTCGActivationSecretMismatch = errors.New("ca: tcg activation secret does not match the credential challenge")

	// ErrTCGActivationSecretRequired is returned when an enrollment
	// completion carries no enrollment id or no activation secret.
	ErrTCGActivationSecretRequired = errors.New("ca: tcg enrollment completion requires the enrollment id and the activated secret")

	// ErrTCGEnrollmentLimit is returned when too many enrollments await
	// their activation secret.
	ErrTCGEnrollmentLimit = errors.New("ca: too many pending tcg enrollments")

	// ErrTCGActivationRequired is returned by the direct TCG-CSR-IDEVID
	// signing route: IAK and IDevID certificates are issued only after the
	// device activates the credential challenge (TCG DevID v1.00 r12
	// §6.1.2 step 9), so callers enroll and complete instead.
	ErrTCGActivationRequired = errors.New("ca: tcg-csr-idevid signing requires credential activation; use device enrollment")

	// ErrAKProfileRefused is returned when generic issuance names the
	// tcg-ak or tcg-iak profile: an attestation key certificate is issued
	// only through device enrollment, which proves the key is TPM-resident
	// (owner ruling 2026, #3013).
	ErrAKProfileRefused error = &profileRefusedError{msg: "ca: attestation key profiles are issued only through device enrollment"}
	// ErrEKProfileRefused is returned when generic issuance names the tcg-ek
	// profile, by its name or by a registry key resolving to it: no generic
	// path takes the credential activation an EK certificate needs (TCG EK
	// Credential Profile v2.7 §2.2), so the refusal is permanent (#2876).
	ErrEKProfileRefused error = &profileRefusedError{msg: "ca: the endorsement key profile is not issued through generic issuance; use ACME endorse-01"}
	// ErrPublisherProfileRefused is returned when issuance names the
	// publisher profile, by its name or by a registry key resolving to it: a
	// publisher certificate is issued only for a DNS name a validated ACME
	// dns-01 authorization proves, and only through SignPublisherCSR
	// (docs/SPEC.md publisher-identity).
	ErrPublisherProfileRefused error = &profileRefusedError{msg: "ca: the publisher profile is issued only after an ACME dns-01 validation of its name"}
	// ErrPublisherKeyResidency is returned by SignPublisherCSR when nothing
	// proves that the certificate request's key is held in a KMS store: no
	// bound key is named, or the backend that holds it does not state that
	// it is one (types.IsKMSStore), as the software backend never does.
	ErrPublisherKeyResidency = errors.New("ca: a publisher certificate requires a key held in a kms store")
	// ErrTCGAKResidencyRequired is returned when an AK certificate, which
	// carries the tcg-cap-verifiedTPMResidency and
	// tcg-cap-verifiedTPMRestricted policy OIDs, is requested without proof
	// of TPM residency: a bare public key, no AK public area, or no EK
	// certificate. TCG TPM 2.0 Keys for Device Identity and Attestation
	// v1.00 r12 §4: "A CA MUST verify TPM residency of a key before signing
	// a certificate that includes TCG OIDs described in section 8.2." The
	// CA issues an AK certificate only through BeginAKActivation and
	// CompleteAKActivation; nothing falls back to issuing without the OIDs.
	ErrTCGAKResidencyRequired = errors.New("ca: ak certificate requires tpm residency proof by credential activation against a verified ek")

	// ErrTCGAKNotRestrictedSigning is returned when the AK public area is
	// not a restricted signing key with fixedTPM and fixedParent set, the
	// attributes the tcg-cap-verifiedTPMRestricted and
	// tcg-cap-verifiedTPMResidency OIDs assert.
	ErrTCGAKNotRestrictedSigning = errors.New("ca: ak public area is not a restricted signing key with fixedTPM and fixedParent")
)

// FIDO2 attestation errors indicate that a certificate signing request cannot
// be issued as a WebAuthn Level 2 section 8.2.1 attestation certificate. Each
// one refuses issuance: a relying party rejects an attestation certificate
// that misses any of these fields, so issuing an incomplete one would only
// move the failure to first registration, where nothing reports why
// attestation stopped working.
var (
	// ErrFIDO2AttestationIssuerIncomplete indicates the issuing CA's own
	// subject carries no country or no organization, so it cannot supply the
	// Subject-C and Subject-O the attestation certificate must assert.
	ErrFIDO2AttestationIssuerIncomplete = errors.New("ca: issuing ca subject cannot supply the fido2 attestation country and organization")

	// ErrFIDO2AttestationSubjectCNRequired indicates the request carries no
	// common name, which section 8.2.1 requires on the attestation certificate.
	ErrFIDO2AttestationSubjectCNRequired = errors.New("ca: fido2 attestation certificate requires a subject common name")

	// ErrFIDO2AttestationAAGUIDMissing indicates the request carries no
	// id-fido-gen-ce-aaguid extension, so the certificate would vouch for no
	// authenticator model.
	ErrFIDO2AttestationAAGUIDMissing = errors.New("ca: request carries no id-fido-gen-ce-aaguid extension")

	// ErrFIDO2AttestationAAGUIDInvalid indicates the id-fido-gen-ce-aaguid
	// extension is not a non-critical DER octet string of exactly 16 bytes.
	ErrFIDO2AttestationAAGUIDInvalid = errors.New("ca: id-fido-gen-ce-aaguid extension is not a 16-byte octet string")

	// ErrFIDO2AttestationAAGUIDNotPermitted indicates the request names an
	// authenticator model the profile does not certify, so nothing was issued.
	//
	// The AAGUID is the certificate's claim about the authenticator's model,
	// and a relying party reads it as the CA's word. The CA can give its word
	// only for the models the operator listed when the profile was built;
	// certifying any other would put a claim in the certificate that nobody
	// vouched for. The accompanying detail names the refused AAGUID.
	ErrFIDO2AttestationAAGUIDNotPermitted = errors.New("ca: id-fido-gen-ce-aaguid extension names an authenticator model this profile does not certify")

	// ErrDICEEvidenceMissing indicates the request carries no
	// tcg-dice-TcbInfo extension, so an IDevID issued from it would assert a
	// device identity while saying nothing about the firmware that identity
	// was derived from.
	ErrDICEEvidenceMissing = errors.New("ca: request carries no tcg-dice-TcbInfo extension")

	// ErrDICEEvidenceInvalid indicates a DICE evidence extension on the
	// request could not be decoded.
	//
	// Evidence the issuer cannot read is never signed. A certificate carrying
	// a DiceTcbInfo the CA could not parse invites a relying party to trust
	// claims nobody checked.
	ErrDICEEvidenceInvalid = errors.New("ca: dice evidence extension could not be decoded")
)
