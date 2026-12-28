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

package apierrors

import (
	"errors"
	"fmt"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/peer"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/peergate"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend"
	tpm2backend "github.com/jeremyhahn/go-xkms/pkg/backend/tpm2"
	"github.com/jeremyhahn/go-xkms/pkg/ca/tlog"
	"github.com/jeremyhahn/go-xkms/pkg/crypto/aead"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility/policystore"
	"github.com/jeremyhahn/go-xkms/pkg/devicereg"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
	"github.com/jeremyhahn/go-xkms/pkg/keyprovider/symmetric"
	"github.com/jeremyhahn/go-xkms/pkg/keyversion"
	"github.com/jeremyhahn/go-xkms/pkg/oidc"
	"github.com/jeremyhahn/go-xkms/pkg/oidc/credential"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	pkgtpm2 "github.com/jeremyhahn/go-xkms/pkg/tpm2"
	tpmpolicy "github.com/jeremyhahn/go-xkms/pkg/tpm2/policy"
	"github.com/jeremyhahn/go-xkms/pkg/types"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// SealStoreSentinelClasses classifies the errors the machine-local
// platform-sealed credential store (pkg/xkms's SealStoreServicer,
// pkg/seal's Store) returns. Both pkg/api/grpc/service_seal_store.go's
// mapSealStoreError and pkg/api/mcp's mirror of it read this table
// (go-xkms#921).
var SealStoreSentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{xkms.ErrNilRequest, ClassInvalidArgument},
	{seal.ErrSecretNotFound, ClassNotFound},
	{seal.ErrInvalidSecretName, ClassInvalidArgument},
	// The backend-credential namespace is not part of platform secrets: a
	// credential's value is write-only (go-xkms#1465).
	{xkms.ErrReservedSecretName, ClassPermissionDenied},
	{seal.ErrResealFailed, ClassInternal},
	// Every operation on this platform-global state is platform-scoped: a
	// tenant-scoped caller is refused with xkms.TenantBindingError, which
	// unwraps to go-qrdb's unknown-tenant sentinel (go-xkms#1226).
	{qrdbsdk.ErrTenantMissing, ClassNotFound},
}

// ImportExportSentinelClasses classifies the backend-layer capability
// sentinels a direct backend.ImportBackend / backend.ExportBackend call can
// return: WrapKey, UnwrapKey, GetImportParameters, ImportKey, ExportKey and
// CopyKey call these backend methods directly rather than through the xkms
// service layer, so the general key-op sentinel tables do not apply to them.
// Both pkg/api/grpc's mapImportExportError and pkg/api/mcp's mirror of it
// read this table (go-xkms#912); it used to be two independently maintained
// copies.
var ImportExportSentinelClasses = []SentinelClass{
	{backend.ErrExportNotSupported, ClassUnimplemented},
	{backend.ErrImportNotSupported, ClassUnimplemented},
	{backend.ErrAsymmetricKeyExportNotAllowed, ClassInvalidArgument},
	{xkms.ErrWrapTargetNotSymmetric, ClassInvalidArgument},
	{backend.ErrKeyNotExportable, ClassPermissionDenied},
	// ErrCallerNonceNotSupported is a malformed request against a backend
	// whose remote encryption service manages its own nonces (AWS KMS, GCP
	// KMS, Vault Transit, the paired phone): the caller asked for a
	// guarantee this backend cannot give, not a capability the backend
	// categorically lacks the way export/import are (go-xkms#1223).
	{backend.ErrCallerNonceNotSupported, ClassInvalidArgument},
}

// AEADSentinelClasses classifies the pkg/crypto/aead nonce-safety domain
// errors that reach the key and crypto operations (Encrypt, WrapKeyByID)
// through the process-wide AEAD nonce guard every backend's Encrypt path
// claims (pkg/backend's ClaimAEADNonce/ClaimGeneratedAEADNonce): a nonce
// this process has already consumed under this key is the caller's request
// repeating a value that must never repeat, not a fault in the server, and
// a full guard is a resource limit reached rather than a permanent refusal.
//
// It also classifies the AES-GCM parameter refusals. Under
// GODEBUG=fips140=only the stdlib refuses an AES-GCM AEAD over a
// caller-supplied nonce or a truncated tag, which pkg/crypto/aead and
// pkg/keyprovider/symmetric report as ErrArbitraryIVGCMUnavailable; a tag
// length NIST SP 800-38D section 5.2.1.2 does not approve is refused in any
// mode. Each is the caller asking for a parameter this process cannot honour
// and can correct by omitting the nonce or the tag length, the same request
// fault as ImportExportSentinelClasses' backend.ErrCallerNonceNotSupported,
// so it is ClassInvalidArgument rather than a server fault (go-xkms#23).
//
// pkg/api/grpc's mapKeyOpError, pkg/api/mcp's mirror of it and
// pkg/api/rest's mapKeyOpError all read this table (go-xkms#1223); REST
// answers the two nonce-guard sentinels from its own keyOpSentinelStatus
// first.
var AEADSentinelClasses = []SentinelClass{
	{aead.ErrNonceReuse, ClassAlreadyExists},
	{aead.ErrNonceTrackerFull, ClassResourceExhausted},
	{aead.ErrArbitraryIVGCMUnavailable, ClassInvalidArgument},
	{symmetric.ErrArbitraryIVGCMUnavailable, ClassInvalidArgument},
	{aead.ErrInvalidGCMTagSize, ClassInvalidArgument},
	{symmetric.ErrInvalidTagSize, ClassInvalidArgument},
}

// PIVSentinelClasses classifies the PIV domain errors pkg/xkms's PIV
// operations (ListPIVSlots, GetPIVCertificate, GeneratePIVKey, ...) return.
// Both pkg/api/grpc's mapPIVError and pkg/api/mcp's mirror of it read this
// table (go-xkms#912).
var PIVSentinelClasses = []SentinelClass{
	{xkms.ErrPIVNotInitialized, ClassFailedPrecondition},
	{xkms.ErrPIVBackendNotFound, ClassNotFound},
	{xkms.ErrPIVInvalidAlgorithm, ClassInvalidArgument},
	{xkms.ErrPIVInvalidSlot, ClassInvalidArgument},
	{xkms.ErrPIVInvalidFormat, ClassInvalidArgument},
	{xkms.ErrPIVKeyNotFound, ClassNotFound},
	// Every operation on this platform-global state is platform-scoped: a
	// tenant-scoped caller is refused with xkms.TenantBindingError, which
	// unwraps to go-qrdb's unknown-tenant sentinel (go-xkms#1227).
	{qrdbsdk.ErrTenantMissing, ClassNotFound},
}

// TrustRootSentinelClasses classifies the errors of the platform trust-root
// store (pkg/attestation/truststore) the TrustRoot* verbs return.
var TrustRootSentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{xkms.ErrNilRequest, ClassInvalidArgument},
	{truststore.ErrCertificateNotFound, ClassNotFound},
	{truststore.ErrCertificateExists, ClassAlreadyExists},
	{truststore.ErrInvalidCertificate, ClassInvalidArgument},
	{truststore.ErrInvalidFingerprint, ClassInvalidArgument},
	{truststore.ErrInvalidPurpose, ClassInvalidArgument},
	{truststore.ErrStoreClosed, ClassUnavailable},
	{errTrustRootListManaged, ClassFailedPrecondition}, // waits on a newer signed list
	// Every operation on this platform-global state is platform-scoped: a
	// tenant-scoped caller is refused with xkms.TenantBindingError, which
	// unwraps to go-qrdb's unknown-tenant sentinel.
	{qrdbsdk.ErrTenantMissing, ClassNotFound},
}

// CryptoPolicySentinelClasses classifies the errors the CryptoPolicy* verbs
// return (pkg/cryptoagility/policystore).
var CryptoPolicySentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{xkms.ErrNilRequest, ClassInvalidArgument},
	{xkms.ErrInvalidCryptoPolicy, ClassInvalidArgument},
	{policystore.ErrRevisionConflict, ClassFailedPrecondition},
	// A caller reaching another tenant's policy, or a tenant writing the
	// operator's, is refused with xkms.TenantBindingError, which unwraps to
	// go-qrdb's unknown-tenant sentinel.
	{qrdbsdk.ErrTenantMissing, ClassNotFound},
}

// PINSentinelClasses classifies the go-qrdb PIN backend domain errors
// (qrdbsdk.ErrPINNotSet, ErrPINLocked, ...) pkg/xkms's PIN operations
// (SetSOPIN, SetUserPIN, ChangeSOPIN, ChangeUserPIN, VerifySOPIN,
// VerifyUserPIN, GetLockoutStatus, ResetLockout) return, plus the
// xkms.ErrNotConfigured every one of those operations returns when no
// qrdbsdk.PINBackend is composed. Both pkg/api/grpc/service_pin.go's
// mapPINError and pkg/api/mcp's mirror of it read this table (go-xkms#773,
// following the go-xkms#912 precedent set for PIV and barrier).
var PINSentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{qrdbsdk.ErrPINNotSet, ClassFailedPrecondition},
	{qrdbsdk.ErrPINLocked, ClassResourceExhausted},
	{qrdbsdk.ErrPINInvalid, ClassUnauthenticated},
	{qrdbsdk.ErrSOPINRequired, ClassUnauthenticated},
	{qrdbsdk.ErrPINTooShort, ClassInvalidArgument},
	{qrdbsdk.ErrPINAlreadySet, ClassAlreadyExists},
	{qrdbsdk.ErrInvalidCurrentPIN, ClassUnauthenticated},
	{qrdbsdk.ErrPINStateCorrupted, ClassDataLoss},
	{qrdbsdk.ErrPINStrategyNotSet, ClassFailedPrecondition},
	// Every operation on this platform-global state is platform-scoped: a
	// tenant-scoped caller is refused with xkms.TenantBindingError, which
	// unwraps to go-qrdb's unknown-tenant sentinel (go-xkms#1227).
	{qrdbsdk.ErrTenantMissing, ClassNotFound},
}

// TPMPolicySentinelClasses classifies the sentinel errors of the TPM policy
// API (pkg/xkms's TPMPolicy* servicer methods over pkg/tpmpolicy) and of TPM2
// key operations routed to a tenant's TPM scope (pkg/backend/tpm2). The typed
// errors of the same domain are classified by TPMPolicyClassOf, which every
// transport reads: the gRPC and MCP servers' TPM policy handlers, the REST
// TPM policy handlers, and each transport's key-operation mapper for the
// scope errors a key operation surfaces.
var TPMPolicySentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{xkms.ErrNilRequest, ClassInvalidArgument},
	{xkms.ErrTenantIDRequired, ClassInvalidArgument},
	{xkms.ErrTPMPolicyNotSupported, ClassInvalidArgument},
	{xkms.ErrTPMPolicyBranchUpdate, ClassInvalidArgument},
	// A tenant-scoped caller naming another tenant, or any tenant-scoped
	// caller of a system-scope operation, is refused with
	// xkms.TenantBindingError, which unwraps to go-qrdb's unknown-tenant
	// sentinel: the target reads as not found.
	{qrdbsdk.ErrTenantMissing, ClassNotFound},
	{tpmpolicy.ErrPolicyNotFound, ClassNotFound},
	{tpmpolicy.ErrScopeNotFound, ClassNotFound},
	{tpmpolicy.ErrNotAssigned, ClassNotFound},
	{tpmpolicy.ErrPolicyExists, ClassAlreadyExists},
	{tpmpolicy.ErrReservedPolicy, ClassInvalidArgument},
	{tpmpolicy.ErrEmptyPCRSelection, ClassInvalidArgument},
	{tpmpolicy.ErrEmptyLocalitySelection, ClassInvalidArgument},
	{tpmpolicy.ErrNoBranches, ClassInvalidArgument},
	{tpmpolicy.ErrEmptyBranch, ClassInvalidArgument},
	{tpmpolicy.ErrPCRValuesSupplied, ClassInvalidArgument},
	{tpmpolicy.ErrNoSuchBranch, ClassInvalidArgument},
	{tpmpolicy.ErrInvalidBranchName, ClassInvalidArgument},
	{tpmpolicy.ErrDuplicateBranch, ClassInvalidArgument},
	{tpmpolicy.ErrNoPCRCondition, ClassInvalidArgument},
	// A branch update from reference values needs a configured signer.
	{tpmpolicy.ErrNoReferenceSigner, ClassFailedPrecondition},
	// A key or sealed object without a password cannot be bound to a policy
	// with an auth_value condition.
	{pkgtpm2.ErrPolicyAuthValueRequired, ClassInvalidArgument},
	{tpmpolicy.ErrSystemScopeMode, ClassInvalidArgument},
	{tpmpolicy.ErrTPMModeNone, ClassFailedPrecondition},
	{tpmpolicy.ErrVTPMUnavailable, ClassFailedPrecondition},
	{tpmpolicy.ErrNotVTPMMode, ClassFailedPrecondition},
	{tpmpolicy.ErrPolicyRevoked, ClassFailedPrecondition},
	{tpm2backend.ErrReservedObject, ClassInvalidArgument},
	{tpm2backend.ErrSymmetricKeysUnsupported, ClassUnimplemented},
	{tpm2backend.ErrTenantImportUnsupported, ClassUnimplemented},
}

// OIDCCredentialSentinelClasses classifies the sentinel errors of the OIDC
// credential API (pkg/xkms's OIDCCredential* servicer methods over
// pkg/oidc/credential). Its typed errors are classified by
// OIDCCredentialClassOf, which every transport reads.
var OIDCCredentialSentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{xkms.ErrNilRequest, ClassInvalidArgument},
	{credential.ErrNotFound, ClassNotFound},
	{credential.ErrExists, ClassAlreadyExists},
	{credential.ErrInvalidName, ClassInvalidArgument},
	{credential.ErrScopeUnsupported, ClassInvalidArgument},
	{credential.ErrInvalidConfig, ClassInvalidArgument},
	{credential.ErrInvalidTokens, ClassInvalidArgument},
	{scope.ErrRefused, ClassPermissionDenied},
	// A rejected refresh token is the credential's state, not a fault in
	// the request: the caller re-logs in or imports.
	{credential.ErrReloginRequired, ClassFailedPrecondition},
	{credential.ErrNoLogin, ClassFailedPrecondition},
	{credential.ErrTokenExpired, ClassFailedPrecondition},
	{credential.ErrNotRefreshable, ClassFailedPrecondition},
	{credential.ErrNoDeviceLogin, ClassFailedPrecondition},
	{credential.ErrFlowUnsupported, ClassFailedPrecondition},
	{credential.ErrConcurrentUpdate, ClassFailedPrecondition},
	{credential.ErrCorruptRecord, ClassDataLoss},
	{oidc.ErrDeviceFlowUnsupported, ClassFailedPrecondition},
	{oidc.ErrDeviceAccessDenied, ClassFailedPrecondition},
	{oidc.ErrDeviceCodeExpired, ClassFailedPrecondition},
	{oidc.ErrDeviceAuthorizationFailed, ClassUnavailable},
	{seal.ErrSealed, ClassUnavailable},
	{seal.ErrTenantNotFound, ClassNotFound},   // the barrier registry's: no barrier, tenant not known
	{qrdbsdk.ErrTenantMissing, ClassNotFound}, // the tenant directory's: no such tenant
}

// OIDCCredentialTypedClasses classifies the typed errors of the OIDC credential API.
// A refresh a retry may save is the upstream being unavailable, a refused configuration
// or path segment the request's fault, a tenant without its own barrier its state.
var OIDCCredentialTypedClasses = []TypedClass{
	{As[*credential.TenantBarrierError], ClassFailedPrecondition},
	{As[*credential.ConfigError], ClassInvalidArgument},
	{As[*scope.InvalidSegmentError], ClassInvalidArgument},
	{As[*scope.InvalidScopeError], ClassInvalidArgument},
	{func(err error) bool {
		var refresh *credential.RefreshError
		return errors.As(err, &refresh) && !refresh.Relogin
	}, ClassUnavailable},
}

// OIDCCredentialClassOf classifies an error of the OIDC credential API: its
// typed errors first, then its sentinels.
func OIDCCredentialClassOf(err error) (Class, bool) {
	if err == nil {
		return ClassInternal, false
	}
	for _, entry := range OIDCCredentialTypedClasses {
		if entry.Match(err) {
			return entry.Class, true
		}
	}
	return ClassOf(OIDCCredentialSentinelClasses, err)
}

// PeerAttestationSentinelClasses classifies the sentinel errors of the
// attested-caller verbs (pkg/xkms's PeerAttestation servicer methods over
// pkg/attestation/peergate). A server without the gate has nothing to
// answer with. Its typed errors are classified by PeerAttestationClassOf,
// which every transport reads.
var PeerAttestationSentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{xkms.ErrNilRequest, ClassInvalidArgument},
}

// PeerAttestationTypedClasses classifies the typed errors of the
// attested-caller verbs:
//
//   - A request whose connection carries no verified client certificate names
//     no peer to attest.
//   - A submission without an outstanding, unexpired challenge, or one whose
//     connection cannot be bound (no TLS 1.3 exporter), is refused for the
//     connection's state, not for its content.
//   - A full challenge table is a capacity limit, a failing evidence store
//     or nonce source a fault a retry may overcome.
var PeerAttestationTypedClasses = []TypedClass{
	{As[*peergate.PeerCertificateError], ClassUnauthenticated},
	{As[*peergate.ChallengeError], ClassFailedPrecondition},
	{As[*peer.ChannelBindingError], ClassFailedPrecondition},
	{As[*peergate.CapacityError], ClassResourceExhausted},
	{As[*peergate.StoreError], ClassUnavailable},
	{As[*peergate.NonceError], ClassUnavailable},
}

// PeerAttestationClassOf classifies an error of the attested-caller verbs:
// its typed errors first, then its sentinels.
func PeerAttestationClassOf(err error) (Class, bool) {
	if err == nil {
		return ClassInternal, false
	}
	for _, entry := range PeerAttestationTypedClasses {
		if entry.Match(err) {
			return entry.Class, true
		}
	}
	return ClassOf(PeerAttestationSentinelClasses, err)
}

// SigningKeySentinelClasses classifies the errors of the repository
// signing-key verbs (pkg/xkms's SigningKey servicer methods over
// pkg/attestation/appraisal, go-xkms#1697). A server without an Appraiser
// has nothing to answer with; a binding change by a caller without
// attestation_signing_keys:bind is refused below the gate too. The
// appraisal's typed errors (RepositoryError, SigningKeyError) wrap these
// sentinels, so this one table classifies them.
var SigningKeySentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{xkms.ErrSigningKeyForbidden, ClassPermissionDenied},
	{appraisal.ErrNilRequest, ClassInvalidArgument},
	{appraisal.ErrInvalidRepository, ClassInvalidArgument},
	{appraisal.ErrInvalidSigningKey, ClassInvalidArgument},
	{appraisal.ErrInvalidTenant, ClassInvalidArgument},
	{appraisal.ErrRecordNotFound, ClassNotFound},
	{appraisal.ErrStoreUnavailable, ClassUnavailable},
	{xkms.ErrKeyNotFound, ClassNotFound},
	{xkms.ErrBackendNotFound, ClassNotFound},
	{refvalue.ErrMalformed, ClassInvalidArgument},
	{refvalue.ErrUnsupportedKey, ClassFailedPrecondition},
}

// SigningKeyClassOf classifies an error of the repository signing-key verbs.
// A repository signer admits its key under key policy on every Sign, so the
// key-policy refusals classify through KeyPolicyClassOf; a retained signer
// whose key moved to a newer version is a failed precondition (obtain a new
// signer), not a missing key.
func SigningKeyClassOf(err error) (Class, bool) {
	// Checked first: the error also matches the key-not-found sentinel.
	if As[*xkms.RepositorySigningKeyChangedError](err) {
		return ClassFailedPrecondition, true
	}
	if As[*xkms.KeyVersionMissingError](err) {
		return ClassFailedPrecondition, true
	}
	// After the overrides: a version name bound in place of a key is a bad
	// argument, not a missing key.
	if class, ok := KeyVersionClassOf(err); ok {
		return class, true
	}
	if class, ok := ClassOf(SigningKeySentinelClasses, err); ok {
		return class, true
	}
	return KeyPolicyClassOf(err)
}

// AttestationAppraisalSentinelClasses classifies the errors of the
// attestation appraisal verbs (pkg/xkms's appraisal servicer methods over
// pkg/attestation/appraisal, go-xkms#1660). A server without an Appraiser
// has nothing to answer with; a request the Appraiser cannot use, or
// evidence it refuses, is the caller's fault. The appraisal's typed errors
// wrap these sentinels. The REST handlers
// (pkg/api/rest/handlers_attestation_appraisal.go), the MCP handlers
// (pkg/api/mcp/handlers_attestation_appraisal.go) and the gRPC service
// (pkg/api/grpc/service_attestation_appraisal.go) all read this one table.
var AttestationAppraisalSentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	// The service's own authorization check refuses below the transport
	// gate: a caller it finds unauthenticated, or one without the
	// permission, is the caller's fault, never a server fault.
	// AttestationAppraisalClientError shows go-qrdb's typed refusal as
	// errAppraisalPermissionDenied.
	{auth.ErrUnauthenticated, ClassUnauthenticated},
	{errAppraisalPermissionDenied, ClassPermissionDenied},
	{appraisal.ErrNilRequest, ClassInvalidArgument},
	{appraisal.ErrInvalidName, ClassInvalidArgument},
	{appraisal.ErrInvalidTenant, ClassInvalidArgument},
	{appraisal.ErrInvalidRepository, ClassInvalidArgument},
	{appraisal.ErrEndorsementInvalid, ClassInvalidArgument},
	{appraisal.ErrReferenceValuesRejected, ClassInvalidArgument},
	{appraisal.ErrInvalidAKIntermediate, ClassInvalidArgument},
	{appraisal.ErrEvidenceRefused, ClassInvalidArgument},
	{appraisal.ErrRecordNotFound, ClassNotFound},
	{appraisal.ErrStoreUnavailable, ClassUnavailable},
	// A repository-signed CoRIM needs the tenant's release signing key: a
	// tenant without it must create the key first, a stable precondition
	// rather than a server fault.
	{xkms.ErrKeyNotFound, ClassFailedPrecondition},
}

// AttestationAppraisalClassOf classifies an error of the attestation
// appraisal verbs.
func AttestationAppraisalClassOf(err error) (Class, bool) {
	return ClassOf(AttestationAppraisalSentinelClasses, err)
}

// AttestationAppraisalClientError returns the error an appraisal client is
// shown for err. A store failure keeps its retryable Unavailable class but
// is shown as the bare appraisal.ErrStoreUnavailable, a fixed message: its
// record key and the backend's text stay server-side. A signer refusal is
// shown without the key ID the repository is bound to. withheld reports that
// err was replaced, so the caller logs the cause.
func AttestationAppraisalClientError(err error) (shown error, withheld bool) {
	// An authorization refusal can carry the authorizer's reason (the
	// grant, the tenant): the caller is shown a fixed message. A refusal is
	// the caller's fault, not a server fault worth an error log.
	if errors.Is(err, auth.ErrUnauthenticated) {
		return auth.ErrUnauthenticated, false
	}
	if As[*qrdbsdk.PermissionDeniedError](err) {
		return errAppraisalPermissionDenied, false
	}
	if errors.Is(err, appraisal.ErrStoreUnavailable) {
		return appraisal.ErrStoreUnavailable, true
	}
	// A refused repository CoRIM names the key the repository is bound
	// to: the caller is shown the refusal without it.
	var refused *appraisal.SignerRefusedError
	if errors.As(err, &refused) {
		return &appraisal.ReferenceValuesRejectedError{Reason: refused.ClientReason()}, true
	}
	// A missing release signing key (or one of its versions) names the key
	// ID the repository is bound to: the caller keeps the failed-precondition
	// class under a fixed message.
	if errors.Is(err, xkms.ErrKeyNotFound) {
		return errAppraisalSigningKeyMissing, true
	}
	return err, false
}

// errAppraisalPermissionDenied is the fixed client message of a caller the
// service's authorization check refuses the permission.
var errAppraisalPermissionDenied = errors.New("attestation appraisal: permission denied")

// errAppraisalSigningKeyMissing is the fixed client message of a repository
// whose release signing key, or the version it is bound to, is missing. It
// wraps xkms.ErrKeyNotFound so it keeps the failed-precondition class.
var errAppraisalSigningKeyMissing = fmt.Errorf("attestation appraisal: the repository's release signing key is unavailable: %w", xkms.ErrKeyNotFound)

// TransparencyLogTypedClasses classifies the typed errors of the
// transparency log verbs (pkg/xkms/servicer_tlog.go). Another tenant's log is
// not found, so a caller learns nothing about it. A log key that cannot sign
// a head is a state of the server the caller can only wait out.
var TransparencyLogTypedClasses = []TypedClass{
	{As[*xkms.TenantBindingError], ClassNotFound},
	{As[*tlog.LogNotFoundError], ClassNotFound},
	{As[*tlog.ReservedKindError], ClassInvalidArgument},
	{As[*tlog.UnknownKindError], ClassInvalidArgument},
	{As[*tlog.InvalidEntryError], ClassInvalidArgument},
	{As[*xkms.LogOfKindError], ClassInvalidArgument},
	{As[*tlog.InvalidLogNameError], ClassInvalidArgument},
	{As[*tlog.IndexOutOfRangeError], ClassInvalidArgument},
	{As[*tlog.SizeOutOfRangeError], ClassInvalidArgument},
	{As[*tlog.UnsupportedKeyError], ClassFailedPrecondition},
}

// TransparencyLogSentinelClasses classifies the sentinel errors of the
// transparency log verbs.
var TransparencyLogSentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{xkms.ErrNilRequest, ClassInvalidArgument},
	{xkms.ErrNoDelegation, ClassPermissionDenied},
	{auth.ErrUnauthenticated, ClassUnauthenticated},
	{errTransparencyLogPermissionDenied, ClassPermissionDenied},
}

// errTransparencyLogPermissionDenied is the fixed client message of a caller
// the service or the node refuses the permission.
var errTransparencyLogPermissionDenied = errors.New("transparency log: permission denied")

// errTransparencyLogInternal is the fixed client message of an unclassified
// transparency log failure.
var errTransparencyLogInternal = errors.New("transparency log: internal error")

// TransparencyLogClientError returns the class of a transparency log error
// and the error a client is shown for it. An authorization refusal loses the
// authorizer's reason. An unclassified error is ClassInternal under a fixed
// message, and withheld reports it, so the caller logs the cause.
func TransparencyLogClientError(err error) (class Class, shown error, withheld bool) {
	if errors.Is(err, auth.ErrUnauthenticated) {
		return ClassUnauthenticated, auth.ErrUnauthenticated, false
	}
	if As[*qrdbsdk.PermissionDeniedError](err) {
		return ClassPermissionDenied, errTransparencyLogPermissionDenied, false
	}
	for _, entry := range TransparencyLogTypedClasses {
		if entry.Match(err) {
			return entry.Class, err, false
		}
	}
	if class, ok := ClassOf(TransparencyLogSentinelClasses, err); ok {
		return class, err, false
	}
	return ClassInternal, errTransparencyLogInternal, true
}

// TypedClass classifies a typed error: Match reports whether an error's
// chain holds the type.
type TypedClass struct {
	// Match reports whether err's chain holds an error of the class's type.
	Match func(err error) bool
	// Class is the classification the type carries.
	Class Class
}

// As reports whether err's chain holds an error of type T.
func As[T error](err error) bool {
	var target T
	return errors.As(err, &target)
}

// TPMPolicyTypedClasses classifies the typed errors of the TPM policy API.
// A policy still assigned to objects, and a scope still holding objects or
// policies, are refusals of the current state (their messages list the
// objects), not faults in the request. So is a stored record that is not in
// its created form, listed first because it wraps the error a request with the same fault gets.
var TPMPolicyTypedClasses = []TypedClass{
	{As[*tpmpolicy.StoredPolicyError], ClassFailedPrecondition},
	{As[*tpmpolicy.PolicyInUseError], ClassFailedPrecondition},
	{As[*tpmpolicy.ScopeInUseError], ClassFailedPrecondition},
	{As[*tpmpolicy.PCRBankUnavailableError], ClassFailedPrecondition},
	{As[*tpmpolicy.InvalidNameError], ClassInvalidArgument},
	{As[*tpmpolicy.InvalidModeError], ClassInvalidArgument},
	{As[*tpmpolicy.InvalidTenantError], ClassInvalidArgument},
	{As[*tpmpolicy.InvalidPCRBankError], ClassInvalidArgument},
	{As[*tpmpolicy.InvalidPCRError], ClassInvalidArgument},
	{As[*tpmpolicy.InvalidLocalityError], ClassInvalidArgument},
	{As[*tpmpolicy.UnknownConditionTypeError], ClassInvalidArgument},
	{As[*tpmpolicy.DuplicateConditionError], ClassInvalidArgument},
	{As[*tpmpolicy.ConditionOperandError], ClassInvalidArgument},
	{As[*tpmpolicy.DescriptionTooLongError], ClassInvalidArgument},
	{As[*tpmpolicy.ReferenceValuesError], ClassInvalidArgument},
	{As[*xkms.InvalidTPMObjectKindError], ClassInvalidArgument},
	{As[*xkms.ErrKeyIDParse], ClassInvalidArgument},
	{isTPMLockout, ClassFailedPrecondition},
	{isUnsealPCRMismatch, ClassFailedPrecondition},
	{isTPMNVExhausted, ClassResourceExhausted},
}

// TPMPolicyClassOf classifies an error of the TPM policy API: its typed
// errors first, then its sentinels.
func TPMPolicyClassOf(err error) (Class, bool) {
	if err == nil {
		return ClassInternal, false
	}
	for _, entry := range TPMPolicyTypedClasses {
		if entry.Match(err) {
			return entry.Class, true
		}
	}
	return ClassOf(TPMPolicySentinelClasses, err)
}

// DeviceSentinelClasses classifies the errors the device verbs
// (XKMSService.DevicePair, DeviceRevoke, DeviceShare, DeviceUnshare and
// DeviceSync) and the paired-device registry (pkg/devicereg) return. REST, gRPC and MCP read it through DeviceClassOf.
var DeviceSentinelClasses = []SentinelClass{
	{xkms.ErrNotConfigured, ClassUnavailable},
	{xkms.ErrNilRequest, ClassInvalidArgument},
	{auth.ErrUnauthenticated, ClassUnauthenticated},
	{devicereg.ErrInvalidTenant, ClassInvalidArgument},
	{devicereg.ErrInvalidID, ClassInvalidArgument},
	{devicereg.ErrInvalidDevice, ClassInvalidArgument},
	{devicereg.ErrDeviceExists, ClassAlreadyExists},
	{devicereg.ErrDeviceNotFound, ClassNotFound},
	{devicereg.ErrRevokeConflict, ClassUnavailable},
	{devicereg.ErrInvalidShare, ClassInvalidArgument},
	{devicereg.ErrDeviceRevoked, ClassFailedPrecondition},
	{devicereg.ErrShareConflict, ClassUnavailable},
}

// DeviceClassOf classifies a device verb's error. The service's own
// Authorizer refusal (go-qrdb's typed PermissionDeniedError) reads as
// permission denied, not as an internal failure.
func DeviceClassOf(err error) (Class, bool) {
	if err == nil {
		return ClassInternal, false
	}
	if As[*qrdbsdk.PermissionDeniedError](err) {
		return ClassPermissionDenied, true
	}
	return ClassOf(DeviceSentinelClasses, err)
}

// KeyVersionTypedClasses classifies the errors of the key-version model
// (pkg/keyversion, and pkg/xkms's version-aware key operations). Every
// transport's key-operation mapper reads it through KeyVersionClassOf before
// its own tables, because the service wraps some of these errors in a
// role-lookup error that would otherwise read as a missing key:
//
//   - A ciphertext that cannot be matched to a version safely, a reserved or
//     invalid version name, is a fault in the request.
//   - A version the key does not have, or whose backend key is gone, is not
//     found.
//   - Disabling or retiring the current version, using a disabled or retired
//     one, or changing a retired one conflicts with the key's current state.
//   - A version record another writer changed since it was read (a stale or
//     concurrent rotation) conflicts with its current state; the caller reads
//     it again and retries.
var KeyVersionTypedClasses = []TypedClass{
	{As[*keyversion.KeyVersionRequiredError], ClassInvalidArgument},
	{As[*keyversion.ReservedKeyIDError], ClassInvalidArgument},
	{As[*keyversion.InvalidVersionError], ClassInvalidArgument},
	{As[*keyversion.InvalidRecordKeyError], ClassInvalidArgument},
	{As[*keyversion.VersionNotFoundError], ClassNotFound},
	{As[*xkms.KeyVersionMissingError], ClassNotFound},
	{As[*keyversion.CurrentVersionError], ClassFailedPrecondition},
	{As[*keyversion.RetiredVersionError], ClassFailedPrecondition},
	{As[*keyversion.VersionUnavailableError], ClassFailedPrecondition},
	{As[*keyversion.VersionConflictError], ClassFailedPrecondition},
	{As[*xkms.KeyExistsError], ClassAlreadyExists},
	{As[*xkms.ErrKeyQuota], ClassResourceExhausted},
	{As[*xkms.KeyRotationUnsupportedError], ClassUnimplemented},
}

// KeyVersionSentinelClasses classifies the key-version model's sentinels.
var KeyVersionSentinelClasses = []SentinelClass{
	{xkms.ErrKeyVersionsNotConfigured, ClassUnavailable},
	{keyversion.ErrVersionConflict, ClassFailedPrecondition},
}

// KeyVersionClassOf classifies an error of the key-version model: its typed
// errors first, then its sentinels.
func KeyVersionClassOf(err error) (Class, bool) {
	if err == nil {
		return ClassInternal, false
	}
	for _, entry := range KeyVersionTypedClasses {
		if entry.Match(err) {
			return entry.Class, true
		}
	}
	return ClassOf(KeyVersionSentinelClasses, err)
}

// KeyPolicyTypedClasses classifies the typed errors of the key management
// API (pkg/xkms's key management operations over pkg/keypolicy) and of the
// policy gate every key operation passes. Every transport's key-operation
// mapper reads it through KeyPolicyClassOf:
//
//   - A field the service cannot store, an operation the key's kind does not
//     support, or a record key that cannot be named is a fault in the request.
//   - A policy field the service cannot enforce (per-operation MFA, automatic
//     rotation) and a backend BackendTest cannot round-trip are capabilities
//     the service lacks.
//   - A revoked key changing status, and a disabled or revoked key used for
//     an operation, conflict with the key's current state.
//   - An operation the key's policy refuses is the caller's lack of
//     permission; a key past its AEAD usage limit (NIST SP 800-38D §8.3) has
//     used up a resource and must be rotated.
//   - A policy record that kept changing under the request is a concurrent
//     write conflict, classified like a key-version conflict; the caller
//     retries. So are crypto-agility policies that changed during every read
//     a key operation made of them.
var KeyPolicyTypedClasses = []TypedClass{
	{As[*xkms.InvalidKeyPolicyError], ClassInvalidArgument},
	{As[*xkms.KeyKindError], ClassInvalidArgument},
	// An RSA key outside the supported size range -- a wrapping key the
	// caller supplied, or a source key a copy would carry -- is a request
	// the caller can correct, whichever wrapper carries it.
	{As[*types.RSAKeySizeError], ClassInvalidArgument},
	{As[*keypolicy.InvalidRecordKeyError], ClassInvalidArgument},
	{As[*xkms.UnenforceablePolicyError], ClassUnimplemented},
	{As[*xkms.BackendTestUnsupportedError], ClassUnimplemented},
	{As[*xkms.KeyStatusTransitionError], ClassFailedPrecondition},
	{As[*xkms.KeyDeletionProtectedError], ClassFailedPrecondition},
	{As[*keypolicy.KeyUnavailableError], ClassFailedPrecondition},
	{As[*keypolicy.PolicyDeniedError], ClassPermissionDenied},
	{As[*keypolicy.SafetyLimitError], ClassResourceExhausted},
	{As[*xkms.KeyPolicyConflictError], ClassFailedPrecondition},
}

// KeyPolicySentinelClasses classifies the key management API's sentinels.
var KeyPolicySentinelClasses = []SentinelClass{
	{xkms.ErrKeyPoliciesNotConfigured, ClassUnavailable},
	{xkms.ErrKeyDeletionInProgress, ClassFailedPrecondition},
	{keypolicy.ErrDeletionWindowTooShort, ClassInvalidArgument},
	{keypolicy.ErrDeletionPending, ClassFailedPrecondition},
	{keypolicy.ErrNotPendingDeletion, ClassFailedPrecondition},
	{keypolicy.ErrDeletionInProgress, ClassFailedPrecondition},
	{policystore.ErrRevisionConflict, ClassFailedPrecondition},
}

// KeyPolicyClassOf classifies an error of the key management API: its typed
// errors first, then its sentinels.
func KeyPolicyClassOf(err error) (Class, bool) {
	if err == nil {
		return ClassInternal, false
	}
	for _, entry := range KeyPolicyTypedClasses {
		if entry.Match(err) {
			return entry.Class, true
		}
	}
	return ClassOf(KeyPolicySentinelClasses, err)
}
