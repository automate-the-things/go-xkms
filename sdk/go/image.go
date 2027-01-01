// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/image"
	"github.com/jeremyhahn/go-xkms/pkg/signing/dsse"
)

// Container image signing re-exported from pkg/image so SDK consumers sign
// and verify images without importing go-xkms/pkg/image directly. An image is
// signed with a KMS crypto.Signer certified under TrustedCA's code-signing
// profile; the DSSE attestation is pushed as an OCI 1.1 referrer and into
// cosign's "sha256-<hex>.att" tag, optionally with an RFC 3161 timestamp.
// ImageVerifier.VerifyImage checks an image's attestations against a root
// store's image-signer roots.

// Image signing and verification types re-exported from pkg/image.
type (
	// ImageReference is a parsed image reference: registry, repository, tag
	// and digest.
	ImageReference = image.Reference

	// ImageSigner signs images and pushes their attestations.
	ImageSigner = image.Signer

	// ImageSignerConfig configures an ImageSigner: the KMS signer, its
	// code-signing certificate and chain, the registry, the transparency
	// log (Log, required: NewImageSigner refuses a nil Log with
	// ErrImageLogRequired) and an optional timestamper.
	ImageSignerConfig = image.SignerConfig

	// ImageSignOptions selects the in-toto predicate an ImageSigner signs.
	ImageSignOptions = image.SignOptions

	// ImageSignResult describes a signed image and where its attestation
	// was stored.
	ImageSignResult = image.SignResult

	// ImageCertificateIssuer certifies a signing key's CSR. TrustedCA
	// implements it.
	ImageCertificateIssuer = image.CertificateIssuer

	// ImageVerifier verifies image attestations against trusted roots.
	ImageVerifier = image.Verifier

	// ImageVerificationResult describes the attestation that verified.
	ImageVerificationResult = image.VerificationResult

	// ImageStatement is an in-toto statement naming the signed image.
	ImageStatement = dsse.Statement

	// ImageStatementSubject is one subject of an ImageStatement.
	ImageStatementSubject = dsse.Subject

	// ImageAttestation is a DSSE attestation as stored in a registry.
	ImageAttestation = image.Attestation

	// ImageRegistryClient pushes and reads image attestations.
	ImageRegistryClient = image.RegistryClient

	// ImageRegistryOptions configures an ImageRegistryClient.
	ImageRegistryOptions = image.RegistryOptions

	// ImageRegistryAuth holds registry credentials.
	ImageRegistryAuth = image.RegistryAuth

	// ImageDescriptor is an OCI content descriptor.
	ImageDescriptor = image.Descriptor

	// ImagePushResult describes where a registry stored an attestation.
	ImagePushResult = image.PushResult

	// ImageTimestamper obtains RFC 3161 timestamps over attestation
	// envelopes.
	ImageTimestamper = image.Timestamper

	// ImageTransparencyLog receives every signed attestation in full before
	// its push, for a caller that keeps a log of its own
	// (ImageSignerConfig.TransparencyLog; nil means no such append). It does
	// not replace the required ImageSignerConfig.Log, an ImageLogAppender,
	// which receives the image-signed entry either way.
	ImageTransparencyLog = image.TransparencyLog

	// ImageLogAppender receives the image-signed entry of every signature
	// an ImageSigner pushes, before the push (ImageSignerConfig.Log). A
	// failed append fails the signing and pushes nothing.
	ImageLogAppender = tlog.Appender

	// ImageKMSSigner is a crypto.Signer whose go-xkms backend vouches for
	// the store holding its key (KMSKey); an ImageSigner signs only with
	// one whose store is a TPM, PKCS#11 or cloud KMS (IsImageKMSStore), and
	// signs through the backend's own signer. KMSKey returns a type internal
	// to go-xkms, so only go-xkms's own signers implement it: the backend
	// signers and XKMSSigner, whose Key names a KMS store only over the
	// SDK's own transports (see XKMSSigner.KMSKey). A signer written outside
	// go-xkms cannot sign images.
	ImageKMSSigner = image.KMSSigner

	// ImageTimestampInfo is a verified RFC 3161 timestamp.
	ImageTimestampInfo = image.TimestampInfo

	// RFC3161Client is an ImageTimestamper backed by an RFC 3161 TSA.
	RFC3161Client = image.RFC3161Client
)

// ImageRootStore supplies the trusted image-signer roots for a purpose.
type ImageRootStore[P ~string] = image.RootStore[P]

// ImageVerifierConfig configures an ImageVerifier: the registry, the root
// store and purpose, the revocation source (Revocations, required:
// NewImageVerifier refuses a nil one with ErrImageRevocationsRequired), an
// optional predicate type and timestamp policy.
type ImageVerifierConfig[P ~string] = image.VerifierConfig[P]

// ImageRevocationSource reports when a signing certificate was revoked, for an
// ImageVerifier. CA implements it for the certificates it issued.
type ImageRevocationSource = image.RevocationSource

// ImageSignerRevokedError is the refusal of an image whose signing
// certificate was revoked, with the revocation time (RevokedAt). It matches
// ErrImageSignerRevoked.
type ImageSignerRevokedError = image.SignerRevokedError

// ImageSigningKeyResolver resolves the key that signs a repository's images
// for an ImageVerifier, such as an AttestationAppraiser's TenantSigningKeys.
type ImageSigningKeyResolver = image.SigningKeyResolver

// ImageRepositorySigners returns the signer of a repository's images, the
// tenant's release key unless the tenant named another; XKMSService
// (pkg/xkms) implements it.
type ImageRepositorySigners = image.RepositorySigners

// PredicateTypeCosign is the predicate type of cosign's default attestation,
// the one an ImageSigner signs when ImageSignOptions names none.
const PredicateTypeCosign = image.PredicateTypeCosign

// Image signing constructors and helpers re-exported from pkg/image.
var (
	// ParseImageReference parses an image reference such as
	// "registry.example.com/team/app:v1".
	ParseImageReference = image.ParseReference

	// NewImageSigner returns an ImageSigner for an ImageSignerConfig.
	NewImageSigner = image.NewSigner

	// IsImageKMSStore reports whether an ImageSigner signs with a key of
	// the store: TPM, PKCS#11 or a cloud KMS.
	IsImageKMSStore = image.IsKMSStore

	// NewRepositoryImageSigner returns an ImageSigner that signs with the
	// repository's key (the release key by default) when the config sets
	// no signer.
	NewRepositoryImageSigner = image.NewRepositorySigner

	// RequestCodeSigningCertificate has a TrustedCA certify a KMS key under
	// its code-signing profile. Only the CSR leaves the KMS.
	RequestCodeSigningCertificate = image.RequestCodeSigningCertificate

	// NewImageRegistryClient returns an ImageRegistryClient.
	NewImageRegistryClient = image.NewRegistryClient

	// NewRFC3161Client returns a client of the TSA at a URL.
	NewRFC3161Client = image.NewRFC3161Client

	// VerifyRFC3161Timestamp verifies a DER TimeStampResp over data against
	// TSA roots.
	VerifyRFC3161Timestamp = image.VerifyTimestamp
)

// NewImageVerifier returns an ImageVerifier for an ImageVerifierConfig. It is
// a function rather than a variable because pkg/image's constructor is
// generic over the root store's purpose type.
func NewImageVerifier[P ~string](cfg *ImageVerifierConfig[P]) (*ImageVerifier, error) {
	return image.NewVerifier(cfg)
}

// Image signing errors re-exported from pkg/image.
var (
	ErrImageInvalidReference          = image.ErrInvalidReference
	ErrImageInvalidDigest             = image.ErrInvalidDigest
	ErrImageDigestRequired            = image.ErrDigestRequired
	ErrImageSignerRequired            = image.ErrSignerRequired
	ErrImageSoftwareKey               = image.ErrSoftwareKey
	ErrImageRepositoryRequired        = image.ErrRepositoryRequired
	ErrImageCertificateRequired       = image.ErrCertificateRequired
	ErrImageRegistryRequired          = image.ErrRegistryRequired
	ErrImageLogRequired               = image.ErrLogRequired
	ErrImageIssuerRequired            = image.ErrIssuerRequired
	ErrImageCommonNameRequired        = image.ErrCommonNameRequired
	ErrImageKeyMismatch               = image.ErrKeyMismatch
	ErrImageNotCodeSigning            = image.ErrNotCodeSigning
	ErrImageCertificateNotValid       = image.ErrCertificateNotValid
	ErrImageUnsupportedKey            = image.ErrUnsupportedKey
	ErrImageCSRFailed                 = image.ErrCSRFailed
	ErrImageCertificateRequestFailed  = image.ErrCertificateRequestFailed
	ErrImageSigningFailed             = image.ErrSigningFailed
	ErrImageTransparencyLogFailed     = image.ErrTransparencyLogFailed
	ErrImageEncodingFailed            = image.ErrEncodingFailed
	ErrImageRegistryRequest           = image.ErrRegistryRequest
	ErrImageRegistryUnavailable       = image.ErrRegistryUnavailable
	ErrImageRegistryAuth              = image.ErrRegistryAuth
	ErrImageRegistryCredentials       = image.ErrRegistryCredentials
	ErrImageManifestNotFound          = image.ErrManifestNotFound
	ErrImageInvalidManifest           = image.ErrInvalidManifest
	ErrImageDigestMismatch            = image.ErrDigestMismatch
	ErrImageResponseTooLarge          = image.ErrResponseTooLarge
	ErrImageResponseRead              = image.ErrResponseRead
	ErrImageInvalidUploadLocation     = image.ErrInvalidUploadLocation
	ErrImageRedirectRefused           = image.ErrRedirectRefused
	ErrImageInvalidRegistryOptions    = image.ErrInvalidRegistryOptions
	ErrImageSubjectRequired           = image.ErrSubjectRequired
	ErrImageRootStoreRequired         = image.ErrRootStoreRequired
	ErrImageRootPurposeRequired       = image.ErrRootPurposeRequired
	ErrImageNoTrustedRoots            = image.ErrNoTrustedRoots
	ErrImageNoAttestation             = image.ErrNoAttestation
	ErrImageNoValidAttestation        = image.ErrNoValidAttestation
	ErrImageInvalidAttestation        = image.ErrInvalidAttestation
	ErrImageInvalidEnvelope           = image.ErrInvalidEnvelope
	ErrImageInvalidStatement          = image.ErrInvalidStatement
	ErrImageSubjectMismatch           = image.ErrSubjectMismatch
	ErrImagePredicateTypeMismatch     = image.ErrPredicateTypeMismatch
	ErrImageSignatureInvalid          = image.ErrSignatureInvalid
	ErrImageUntrustedSigner           = image.ErrUntrustedSigner
	ErrImageSigningKeyMismatch        = image.ErrSigningKeyMismatch
	ErrImageRevocationsRequired       = image.ErrRevocationsRequired
	ErrImageSignerRevoked             = image.ErrSignerRevoked
	ErrImageTimestampURLInvalid       = image.ErrTimestampURLInvalid
	ErrImageTimestampDataRequired     = image.ErrTimestampDataRequired
	ErrImageTimestampFailed           = image.ErrTimestampFailed
	ErrImageTimestampRejected         = image.ErrTimestampRejected
	ErrImageInvalidTimestamp          = image.ErrInvalidTimestamp
	ErrImageTimestampMismatch         = image.ErrTimestampMismatch
	ErrImageTimestampSignatureInvalid = image.ErrTimestampSignatureInvalid
	ErrImageTimestampUntrusted        = image.ErrTimestampUntrusted
	ErrImageTimestampExtKeyUsage      = image.ErrTimestampExtKeyUsage
	ErrImageTimestampRootsRequired    = image.ErrTimestampRootsRequired
	ErrImageTimestampRequired         = image.ErrTimestampRequired
	ErrImageUnsupportedAlgorithm      = image.ErrUnsupportedAlgorithm
)
