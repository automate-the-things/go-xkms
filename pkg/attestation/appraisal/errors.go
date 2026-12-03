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

package appraisal

import (
	"errors"
	"strconv"
)

var (
	// ErrNilRequest indicates a nil request or evidence argument.
	ErrNilRequest = errors.New("attestation: nil request")

	// ErrInvalidName indicates an endorsement or reference-values name that
	// cannot be stored. See NameError.
	ErrInvalidName = errors.New("attestation: invalid name")

	// ErrEndorsementInvalid indicates an endorsement that cannot be stored.
	// See EndorsementInvalidError.
	ErrEndorsementInvalid = errors.New("attestation: invalid endorsement")

	// ErrRecordNotFound indicates a missing endorsement or reference values.
	// See RecordNotFoundError.
	ErrRecordNotFound = errors.New("attestation: record not found")

	// ErrReferenceValuesRejected indicates a signed CoRIM no stored
	// reference-signer endorsement verifies. See ReferenceValuesRejectedError.
	ErrReferenceValuesRejected = errors.New("attestation: reference values rejected")

	// ErrStoreUnavailable indicates the endorsement and reference-values store
	// failed. See StoreError.
	ErrStoreUnavailable = errors.New("attestation: store unavailable")

	// ErrInvalidConfig indicates an Appraiser or Store built from an unusable
	// configuration. See ConfigError.
	ErrInvalidConfig = errors.New("attestation: invalid configuration")

	// ErrInvalidTenant indicates a tenant that names no record scope. See
	// TenantError.
	ErrInvalidTenant = errors.New("attestation: invalid tenant")

	// ErrHostNotVerified indicates the Verifier did not verify a host's
	// evidence. See HostAppraisalError.
	ErrHostNotVerified = errors.New("attestation: host evidence not verified")

	// ErrPCRMismatch indicates a quoted PCR the reference values do not
	// admit. A HostAppraisalError with divergent PCRs reports it.
	ErrPCRMismatch = errors.New("attestation: PCR value does not match the reference values")

	// ErrReferenceBankUncovered indicates reference values that hold no PCR
	// digest in the quoted bank. See ReferenceBankUncoveredError.
	ErrReferenceBankUncovered = errors.New("attestation: reference values do not cover the quoted PCR bank")

	// ErrQuoteNotBound indicates PCR values that cannot be tied to the signed
	// quote. See QuoteBindingError.
	ErrQuoteNotBound = errors.New("attestation: PCR values are not bound to the quote")

	// ErrQuotedPCRDigestMismatch indicates PCR values that do not reproduce
	// the signed quote's pcrDigest. See QuotedPCRDigestMismatchError.
	ErrQuotedPCRDigestMismatch = errors.New("attestation: PCR values do not reproduce the quoted digest")

	// ErrPCRBankUnavailable indicates a PCR bank the TPM did not report. See
	// PCRBankUnavailableError.
	ErrPCRBankUnavailable = errors.New("attestation: PCR bank unavailable")

	// ErrInvalidRepository indicates a repository that names no signing-key
	// binding. See RepositoryError.
	ErrInvalidRepository = errors.New("attestation: invalid repository")

	// ErrInvalidSigningKey indicates a binding whose key ID or backend is
	// malformed. See SigningKeyError.
	ErrInvalidSigningKey = errors.New("attestation: invalid signing key")

	// ErrSigningKeyRefused indicates a signature by a key other than the one
	// that signs the repository. See SignerRefusedError.
	ErrSigningKeyRefused = errors.New("attestation: signature is not by the repository's signing key")

	// ErrInvalidAKIntermediate indicates evidence whose attestation key
	// intermediates hold a nil certificate. See AKIntermediateError.
	ErrInvalidAKIntermediate = errors.New("attestation: invalid attestation key intermediate certificate")

	// ErrEvidenceRefused indicates device evidence (an Android key
	// attestation chain or a TPM EK certificate) that did not verify under
	// the tenant's endorsements. See EvidenceRefusedError.
	ErrEvidenceRefused = errors.New("attestation: evidence refused")

	// ErrNoApplicationAllowList indicates an Android appraisal for a tenant
	// with no application allow-list configured; it fails closed.
	ErrNoApplicationAllowList = errors.New("attestation: no android application allow-list for the tenant")

	// ErrNoAttestedApplication indicates an Android key attestation that
	// names no attesting application.
	ErrNoAttestedApplication = errors.New("attestation: android attestation names no application")

	// ErrApplicationNotAllowed indicates an attested Android application, or
	// its signing digest, the tenant's allow-list does not hold.
	ErrApplicationNotAllowed = errors.New("attestation: android application not on the tenant's allow-list")
)

// EvidenceRefusedError refuses device evidence: the chain is empty or does
// not parse, no endorsement of the check's kind is stored, the chain does not
// anchor in one, or a policy the evidence must satisfy fails.
type EvidenceRefusedError struct {
	// Check names the appraisal that refused, such as
	// AppraisalCheckAndroidKey or AppraisalCheckEKCertificate.
	Check string
	// Cause is the verification failure.
	Cause error
}

// Error returns a human-readable description.
func (e *EvidenceRefusedError) Error() string {
	return "attestation: " + e.Check + " refused: " + e.Cause.Error()
}

// Unwrap returns ErrEvidenceRefused and the verification failure.
func (e *EvidenceRefusedError) Unwrap() []error { return []error{ErrEvidenceRefused, e.Cause} }

// EvidenceRefusedCode is the wire code a server sends with a device evidence
// refusal, so a remote client can restore ErrEvidenceRefused.
const EvidenceRefusedCode = "EVIDENCE_REFUSED"

// RemoteEvidenceRefusedError is a device evidence refusal a remote server
// reported with EvidenceRefusedCode. It matches ErrEvidenceRefused and the
// transport error that carried it.
type RemoteEvidenceRefusedError struct {
	// Cause is the transport error the refusal arrived as.
	Cause error
}

// Error returns the transport error's message.
func (e *RemoteEvidenceRefusedError) Error() string { return e.Cause.Error() }

// Unwrap returns ErrEvidenceRefused and the transport error.
func (e *RemoteEvidenceRefusedError) Unwrap() []error {
	return []error{ErrEvidenceRefused, e.Cause}
}

// AKIntermediateError reports a nil entry in the attestation key
// intermediates of host or container evidence.
type AKIntermediateError struct {
	// Index is the position of the nil entry.
	Index int
}

// Error returns a human-readable description.
func (e *AKIntermediateError) Error() string {
	return "attestation: attestation key intermediate " + strconv.Itoa(e.Index) + " is nil"
}

// Unwrap returns ErrInvalidAKIntermediate.
func (e *AKIntermediateError) Unwrap() error { return ErrInvalidAKIntermediate }

// RepositoryError reports a repository that is not an OCI repository path.
type RepositoryError struct {
	Repository string
}

// Error returns a human-readable description.
func (e *RepositoryError) Error() string {
	return "attestation: repository " + strconv.Quote(e.Repository) + " must be an OCI repository path of at most " +
		strconv.Itoa(maxRepositoryLen) + " bytes"
}

// Unwrap returns ErrInvalidRepository.
func (e *RepositoryError) Unwrap() error { return ErrInvalidRepository }

// SigningKeyError reports a binding whose key ID or backend is malformed.
type SigningKeyError struct {
	KeyID string
	Cause error
}

// Error returns a human-readable description.
func (e *SigningKeyError) Error() string {
	return "attestation: invalid signing key " + strconv.Quote(e.KeyID) + ": " + e.Cause.Error()
}

// Unwrap returns ErrInvalidSigningKey and the validation failure.
func (e *SigningKeyError) Unwrap() []error { return []error{ErrInvalidSigningKey, e.Cause} }

// SignerRefusedError refuses signed reference values of a repository that
// the repository's signing key did not sign. It is the Cause of the
// *ReferenceValuesRejectedError the refusal returns.
type SignerRefusedError struct {
	// Repository is the repository the reference values belong to.
	Repository string
	// KeyID is the key that signs the repository.
	KeyID string
	// Cause is the signature verification failure.
	Cause error
}

// Error reports the repository, its key and the failure.
func (e *SignerRefusedError) Error() string {
	return "attestation: reference values of " + e.Repository + " are not signed by key " + e.KeyID + ": " + e.Cause.Error()
}

// Unwrap returns ErrSigningKeyRefused and the verification failure.
func (e *SignerRefusedError) Unwrap() []error { return []error{ErrSigningKeyRefused, e.Cause} }

// ClientReason is the refusal as a caller is shown it: the repository, but
// neither the key ID it is bound to nor the verifier's text, which stay in
// the server's log.
func (e *SignerRefusedError) ClientReason() string {
	return "reference values of " + e.Repository + " are not signed by the repository's signing key"
}

// rejectionReason is the reason a caller is shown for rejected reference
// values: a signer refusal's ClientReason, otherwise the rejection's Reason.
func rejectionReason(rejected *ReferenceValuesRejectedError) string {
	var refused *SignerRefusedError
	if errors.As(rejected.Cause, &refused) {
		return refused.ClientReason()
	}
	return rejected.Reason
}

// NameError reports an invalid endorsement or reference-values name.
type NameError struct {
	Name string
}

// Error returns a human-readable description.
func (e *NameError) Error() string {
	return "attestation: name " + strconv.Quote(e.Name) + " must be 1-" +
		strconv.Itoa(maxNameLen) + " bytes without '/'"
}

// Unwrap returns ErrInvalidName.
func (e *NameError) Unwrap() error { return ErrInvalidName }

// EndorsementInvalidError reports an endorsement that cannot be stored.
type EndorsementInvalidError struct {
	Reason string
}

// Error returns a human-readable description.
func (e *EndorsementInvalidError) Error() string {
	return "attestation: invalid endorsement: " + e.Reason
}

// Unwrap returns ErrEndorsementInvalid.
func (e *EndorsementInvalidError) Unwrap() error { return ErrEndorsementInvalid }

// RecordNotFoundError reports a missing endorsement or reference values.
type RecordNotFoundError struct {
	Kind string
	Name string
}

// Error returns a human-readable description.
func (e *RecordNotFoundError) Error() string {
	return "attestation: " + e.Kind + " " + strconv.Quote(e.Name) + " not found"
}

// Unwrap returns ErrRecordNotFound.
func (e *RecordNotFoundError) Unwrap() error { return ErrRecordNotFound }

// ReferenceValuesRejectedError reports a signed CoRIM that no stored
// reference-signer endorsement verifies, or that carries no usable PCR
// reference values.
type ReferenceValuesRejectedError struct {
	Reason string
	Cause  error
}

// Error returns a human-readable description.
func (e *ReferenceValuesRejectedError) Error() string {
	return "attestation: reference values rejected: " + e.Reason
}

// Unwrap returns ErrReferenceValuesRejected and the verification failure.
func (e *ReferenceValuesRejectedError) Unwrap() []error {
	if e.Cause == nil {
		return []error{ErrReferenceValuesRejected}
	}
	return []error{ErrReferenceValuesRejected, e.Cause}
}

// StoreError reports a failed store operation on one record key.
type StoreError struct {
	Op  string
	Key string
	Err error
}

// Error returns a human-readable description.
func (e *StoreError) Error() string {
	return "attestation: store " + e.Op + " " + strconv.Quote(e.Key) + ": " + e.Err.Error()
}

// Unwrap returns ErrStoreUnavailable and the store failure.
func (e *StoreError) Unwrap() []error { return []error{ErrStoreUnavailable, e.Err} }

// ConfigError reports an unusable Appraiser or Store configuration.
type ConfigError struct {
	Field  string
	Reason string
	Cause  error
}

// Error returns a human-readable description.
func (e *ConfigError) Error() string {
	msg := "attestation: invalid configuration: " + e.Field + " " + e.Reason
	if e.Cause != nil {
		msg += ": " + e.Cause.Error()
	}
	return msg
}

// Unwrap returns ErrInvalidConfig and the cause.
func (e *ConfigError) Unwrap() []error {
	if e.Cause == nil {
		return []error{ErrInvalidConfig}
	}
	return []error{ErrInvalidConfig, e.Cause}
}

// TenantError reports a tenant that names no record scope.
type TenantError struct {
	Tenant string
	Cause  error
}

// Error returns a human-readable description.
func (e *TenantError) Error() string {
	return "attestation: invalid tenant " + strconv.Quote(e.Tenant) + ": " + e.Cause.Error()
}

// Unwrap returns ErrInvalidTenant and the scope failure.
func (e *TenantError) Unwrap() []error { return []error{ErrInvalidTenant, e.Cause} }
