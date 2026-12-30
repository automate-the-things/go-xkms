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

// This file re-exports the closed set of go-qrdb/sdk/go types that go-xkms's
// own crypto and identity surface is expressed in: ceremony and barrier
// types, seal/strategy types, and error plumbing shared with them. It does
// NOT re-export the qrdb database surface (KV, MVCC, SQL, vector,
// time-series, index, collections, lock, lease, transaction, batch, watch,
// or volume-pool types) — see
// ../../../handbook/software/docs/00-ownership-and-sdk-boundary.md L5.
// Consumers needing the database surface import
// github.com/jeremyhahn/go-qrdb/sdk/go directly.
//
// Every alias is prefixed with QRDB to avoid name collisions with
// go-xkms's own types, except the service clients: those keep go-qrdb's own
// names (row qrdb-commands of docs/SPEC.md).

package xkms

import (
	qrdb "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// ==========================================================================
// Service clients (from sdk/go/transport), under go-qrdb's own names
// ==========================================================================

// BarrierClient manages the barrier that protects a node's data at rest.
type BarrierClient = qrdbtransport.BarrierClient

// CeremonyClient runs a node's initialization ceremony.
type CeremonyClient = qrdbtransport.CeremonyClient

// BackupClient creates, lists, verifies and restores backups.
type BackupClient = qrdbtransport.BackupClient

// AuditClient writes, queries and verifies the node's audit trail.
type AuditClient = qrdbtransport.AuditClient

// InvitationClient invites a user and redeems an invitation.
type InvitationClient = qrdbtransport.InvitationClient

// ==========================================================================
// Ceremony types (from types_ceremony.go)
// ==========================================================================

// QRDBCeremonyState represents the current state of the initialization ceremony.
type QRDBCeremonyState = qrdb.CeremonyState

// QRDBCeremonyState constants.
const (
	QRDBStateAwaitingInit = qrdb.StateAwaitingInit
	QRDBStateEnrolling    = qrdb.StateEnrolling
	QRDBStateOperational  = qrdb.StateOperational
)

// QRDBOfficerConfig holds the configuration for an SO officer in M-of-N mode.
type QRDBOfficerConfig = qrdb.OfficerConfig

// QRDBCeremonyConfig holds the full ceremony configuration.
type QRDBCeremonyConfig = qrdb.CeremonyConfig

// QRDBInitResult holds the result of a ceremony initialization.
type QRDBInitResult = qrdb.InitResult

// QRDBChallengeResponse holds the nonce challenge for officer cert claims.
type QRDBChallengeResponse = qrdb.ChallengeResponse

// QRDBSignCSRInitResult holds the result of a CSR signing during init.
type QRDBSignCSRInitResult = qrdb.SignCSRInitResult

// QRDBCeremonyCA is the interface the ceremony uses to issue certificates.
type QRDBCeremonyCA = qrdb.CeremonyCA

// QRDBSignCSROptions configures CSR signing behavior.
type QRDBSignCSROptions = qrdb.SignCSROptions

// QRDBIssueCertRequest holds a certificate issuance request.
type QRDBIssueCertRequest = qrdb.IssueCertRequest

// QRDBIssuedCert holds a newly issued certificate.
type QRDBIssuedCert = qrdb.IssuedCert

// QRDBCeremonyService manages the initialization ceremony lifecycle.
type QRDBCeremonyService = qrdb.CeremonyService

// QRDBThresholdOptions configures HSM threshold initialization.
type QRDBThresholdOptions = qrdb.ThresholdOptions

// QRDBThresholdStatus reports the status of HSM threshold operations.
type QRDBThresholdStatus = qrdb.ThresholdStatus

// QRDBThresholdInitializer is the interface for HSM threshold implementations.
type QRDBThresholdInitializer = qrdb.ThresholdInitializer

// QRDBNoopThresholdInitializer is a no-op threshold initializer for non-HSM modes.
type QRDBNoopThresholdInitializer = qrdb.NoopThresholdInitializer

// QRDBThresholdFactory creates ThresholdInitializer instances.
type QRDBThresholdFactory = qrdb.ThresholdFactory

// QRDBThresholdRegistry manages vendor-specific threshold implementations.
type QRDBThresholdRegistry = qrdb.ThresholdRegistry

// Ceremony constructors.
var (
	QRDBNewCeremonyService   = qrdb.NewCeremonyService
	QRDBNewThresholdRegistry = qrdb.NewThresholdRegistry
)

// ==========================================================================
// Ceremony error types (from types_ceremony_errors.go)
// ==========================================================================

// Ceremony sentinel errors.
var (
	QRDBErrCeremonyNilConfig                   = qrdb.ErrCeremonyNilConfig
	QRDBErrCeremonyNilBarrier                  = qrdb.ErrCeremonyNilBarrier
	QRDBErrCeremonyNilLogger                   = qrdb.ErrCeremonyNilLogger
	QRDBErrCeremonyNilStore                    = qrdb.ErrCeremonyNilStore
	QRDBErrCeremonyAlreadyInitialized          = qrdb.ErrCeremonyAlreadyInitialized
	QRDBErrCeremonyInvalidSOPIN                = qrdb.ErrCeremonyInvalidSOPIN
	QRDBErrCeremonyInvalidUserPIN              = qrdb.ErrCeremonyInvalidUserPIN
	QRDBErrCeremonyInvalidThreshold            = qrdb.ErrCeremonyInvalidThreshold
	QRDBErrCeremonyNoOfficers                  = qrdb.ErrCeremonyNoOfficers
	QRDBErrCeremonyInvalidCSR                  = qrdb.ErrCeremonyInvalidCSR
	QRDBErrCeremonyDuplicateUsername           = qrdb.ErrCeremonyDuplicateUsername
	QRDBErrCeremonyShareAlreadyClaimed         = qrdb.ErrCeremonyShareAlreadyClaimed
	QRDBErrCeremonyShareNotFound               = qrdb.ErrCeremonyShareNotFound
	QRDBErrCeremonyChallengeVerificationFailed = qrdb.ErrCeremonyChallengeVerificationFailed
	QRDBErrCeremonyUserNotFound                = qrdb.ErrCeremonyUserNotFound
	QRDBErrCeremonyThresholdNotSupported       = qrdb.ErrCeremonyThresholdNotSupported
	QRDBErrCeremonyVendorNotRegistered         = qrdb.ErrCeremonyVendorNotRegistered
	QRDBErrCeremonyVendorNotAvailable          = qrdb.ErrCeremonyVendorNotAvailable
	QRDBErrCeremonyInitFailed                  = qrdb.ErrCeremonyInitFailed
	QRDBErrCeremonyCANotInitialized            = qrdb.ErrCeremonyCANotInitialized
	QRDBErrCeremonyMissingCSRPEM               = qrdb.ErrCeremonyMissingCSRPEM
	QRDBErrCeremonyMissingUsername             = qrdb.ErrCeremonyMissingUsername
	QRDBErrCeremonyMissingRole                 = qrdb.ErrCeremonyMissingRole
	QRDBErrCeremonyInvalidRole                 = qrdb.ErrCeremonyInvalidRole
	QRDBErrCeremonyCSRSigningFailed            = qrdb.ErrCeremonyCSRSigningFailed
	QRDBErrCeremonyNotInitializedOrEnrolling   = qrdb.ErrCeremonyNotInitializedOrEnrolling
	QRDBErrCeremonyChallengeExpired            = qrdb.ErrCeremonyChallengeExpired
	QRDBErrCeremonyChallengeNotFound           = qrdb.ErrCeremonyChallengeNotFound
)

// Ceremony error types.
type (
	QRDBCeremonyShamirSplitError = qrdb.CeremonyShamirSplitError
	QRDBCeremonyCSRParseError    = qrdb.CeremonyCSRParseError
	QRDBCeremonyCertEncodeError  = qrdb.CeremonyCertEncodeError
	QRDBCeremonyShareStoreError  = qrdb.CeremonyShareStoreError
	QRDBCeremonyCABundleError    = qrdb.CeremonyCABundleError
	QRDBCeremonySPKIPinError     = qrdb.CeremonySPKIPinError
)

// ==========================================================================
// Error types (from types_errors.go)
// ==========================================================================

// QRDBErrorCode classifies database errors into categories.
type QRDBErrorCode = qrdb.ErrorCode

// QRDB structured error types.
type (
	QRDBError                  = qrdb.QRDBError
	QRDBQuotaExceededError     = qrdb.QuotaExceededError
	QRDBMessageError           = qrdb.MessageError
	QRDBWrappedMessageError    = qrdb.WrappedMessageError
	QRDBParameterNotFoundError = qrdb.ParameterNotFoundError
)

// QRDB error constructors.
var (
	QRDBNewError   = qrdb.NewError
	QRDBNewErrorf  = qrdb.NewErrorf
	QRDBWrapError  = qrdb.WrapError
	QRDBWrapErrorf = qrdb.WrapErrorf
)

// QRDB error query helpers.
var (
	QRDBIsErrorCode                    = qrdb.IsErrorCode
	QRDBAsError                        = qrdb.AsError
	QRDBErrorCodeOf                    = qrdb.ErrorCodeOf
	QRDBErrorOperationOf               = qrdb.ErrorOperationOf
	QRDBIsRetryableError               = qrdb.IsRetryableError
	QRDBErrorContext                   = qrdb.ErrorContext
	QRDBIsErrorNotFound                = qrdb.IsErrorNotFound
	QRDBIsErrorCanceled                = qrdb.IsErrorCanceled
	QRDBIsErrorInvalidInput            = qrdb.IsErrorInvalidInput
	QRDBIsErrorResourceExhausted       = qrdb.IsErrorResourceExhausted
	QRDBIsErrorSystemKeyspaceViolation = qrdb.IsErrorSystemKeyspaceViolation
	QRDBIsErrorCrossTenantAccess       = qrdb.IsErrorCrossTenantAccess
	QRDBIsErrorMissingTenantContext    = qrdb.IsErrorMissingTenantContext
	QRDBIsErrorQuotaExceeded           = qrdb.IsErrorQuotaExceeded
	QRDBIsErrorMissingJustification    = qrdb.IsErrorMissingJustification
	QRDBIsErrorMissingUserContext      = qrdb.IsErrorMissingUserContext
	QRDBIsErrorCircuitOpen             = qrdb.IsErrorCircuitOpen
)

// QRDB convenience error constructors.
var (
	QRDBErrorNotFound                   = qrdb.ErrorNotFound
	QRDBErrorAlreadyExists              = qrdb.ErrorAlreadyExists
	QRDBErrorInvalidInput               = qrdb.ErrorInvalidInput
	QRDBErrorInvalidInputf              = qrdb.ErrorInvalidInputf
	QRDBErrorTimeout                    = qrdb.ErrorTimeout
	QRDBErrorInternal                   = qrdb.ErrorInternal
	QRDBErrorInternalf                  = qrdb.ErrorInternalf
	QRDBErrorUnavailable                = qrdb.ErrorUnavailable
	QRDBErrorUnavailablef               = qrdb.ErrorUnavailablef
	QRDBErrorNotImplemented             = qrdb.ErrorNotImplemented
	QRDBErrorCircuitOpen                = qrdb.ErrorCircuitOpen
	QRDBNewQuotaExceededError           = qrdb.NewQuotaExceededError
	QRDBNewSystemKeyspaceViolationError = qrdb.NewSystemKeyspaceViolationError
	QRDBNewCrossTenantAccessError       = qrdb.NewCrossTenantAccessError
	QRDBNewMissingTenantContextError    = qrdb.NewMissingTenantContextError
	QRDBNewMissingJustificationError    = qrdb.NewMissingJustificationError
	QRDBNewMissingUserContextError      = qrdb.NewMissingUserContextError
)

// ==========================================================================
// Interface types (from types_interfaces.go)
// ==========================================================================

// QRDBLogger is the logging interface used throughout go-qrdb.
type QRDBLogger = qrdb.Logger

// QRDBLogLevel identifies the severity of a log message.
type QRDBLogLevel = qrdb.LogLevel

// QRDBLogLevel constants.
const (
	QRDBLogLevelDebug = qrdb.LogLevelDebug
	QRDBLogLevelInfo  = qrdb.LogLevelInfo
	QRDBLogLevelWarn  = qrdb.LogLevelWarn
	QRDBLogLevelError = qrdb.LogLevelError
	QRDBLogLevelFatal = qrdb.LogLevelFatal
)

// QRDBRaftNode is the interface for Raft consensus node operations.
type QRDBRaftNode = qrdb.RaftNode

// ==========================================================================
// Seal types (from types_seal.go)
// ==========================================================================

// QRDBSealMode identifies the sealing mode (auto vs Shamir).
type QRDBSealMode = qrdb.SealMode

// QRDBSealMode constants.
const (
	QRDBSealModeAuto   = qrdb.SealModeAuto
	QRDBSealModeShamir = qrdb.SealModeShamir
)

// Seal core interfaces.
type (
	QRDBEncryptionBarrier = qrdb.EncryptionBarrier
)

// Seal strategy types.
type (
	QRDBStrategyID           = qrdb.StrategyID
	QRDBSealingStrategy      = qrdb.SealingStrategy
	QRDBSymmetricEncrypter   = qrdb.SymmetricEncrypter
	QRDBStorageBackend       = qrdb.StorageBackend
	QRDBCredentials          = qrdb.Credentials
	QRDBSealedRootKey        = qrdb.SealedRootKey
	QRDBShareAccumulator     = qrdb.ShareAccumulator
	QRDBShareSplitter        = qrdb.ShareSplitter
	QRDBQuorumProgress       = qrdb.QuorumProgress
	QRDBShamirInitResult     = qrdb.ShamirInitResult
	QRDBShamirConfig         = qrdb.ShamirConfig
	QRDBSoftwareStrategy     = qrdb.SoftwareStrategy
	QRDBEpochBarrier         = qrdb.EpochBarrier
	QRDBEpochBarrierConfig   = qrdb.EpochBarrierConfig
	QRDBInvocationCounter    = qrdb.InvocationCounter
	QRDBNonceTrackerProvider = qrdb.NonceTrackerProvider
	QRDBAEADProvider         = qrdb.AEADProvider
	QRDBSymmetricAlgorithm   = qrdb.SymmetricAlgorithm
)

// Seal barrier types.
type (
	QRDBStorageBarrier      = qrdb.StorageBarrier
	QRDBBarrierConfig       = qrdb.BarrierConfig
	QRDBBarrierStatus       = qrdb.BarrierStatus
	QRDBBarrierRegistry     = qrdb.BarrierRegistry
	QRDBTenantBarrier       = qrdb.TenantBarrier
	QRDBTenantBarrierConfig = qrdb.TenantBarrierConfig
	QRDBMemoryBackend       = qrdb.MemoryBackend
	QRDBNamespacedBackend   = qrdb.NamespacedBackend
)

// QRDBShamirStrategy implements Shamir secret sharing as a sealing strategy.
type QRDBShamirStrategy = qrdb.ShamirStrategy

// Seal store types.
type (
	QRDBSealStore       = qrdb.SealStore
	QRDBSealStoreStatus = qrdb.SealStoreStatus
)

// Seal storage adapter types.
type (
	QRDBLegacyStorage  = qrdb.LegacyStorage
	QRDBStorageAdapter = qrdb.StorageAdapter
)

// Recovery and root token types.
type (
	QRDBRecoveryKeyResult = qrdb.RecoveryKeyResult
	QRDBRootToken         = qrdb.RootToken
)

// Seal audit types.
type (
	QRDBAuditEvent  = qrdb.AuditEvent
	QRDBAuditLogger = qrdb.AuditLogger

	// QRDBNodeAuditEvent is one audited service decision.
	QRDBNodeAuditEvent = qrdb.NodeAuditEvent
	// QRDBNodeAuditLogger is the sink every audited service decision goes
	// to; nil leaves auditing off.
	QRDBNodeAuditLogger = qrdb.NodeAuditLogger
)

// Node audit query types: the filter and page of go-qrdb's compliance-grade
// audit sink (Emit, Query, Close; QRDBNodeAuditLogger and QRDBNodeAuditEvent
// above). A process that hosts no go-qrdb node, such as xkey, writes its audit
// events to one of these sinks.
type (
	QRDBNodeAuditFilter = qrdb.NodeAuditFilter
	QRDBNodeAuditPage   = qrdb.NodeAuditPage
)

// NewQRDBAuditFileLogger opens go-qrdb's SHA-256 hash-chained, tamper-evident
// audit file at path as a node audit sink.
func NewQRDBAuditFileLogger(path string) (QRDBNodeAuditLogger, error) {
	return qrdb.NewAuditFileLogger(path)
}

// NewQRDBAuditRingBuffer returns go-qrdb's in-memory node audit sink holding
// the most recent capacity events.
func NewQRDBAuditRingBuffer(capacity int) QRDBNodeAuditLogger {
	return qrdb.NewAuditRingBuffer(capacity)
}

// Identity and RBAC types: the go-qrdb authorizer and the identity it
// decides for. Consumers authorize over these instead of keeping a local
// authorizer (SPEC row authz-xkey-uid0).
type (
	QRDBAuthorizer = qrdb.Authorizer
	QRDBIdentity   = qrdb.Identity
)

// QRDBPermissionAuditRead is go-qrdb's permission to read audit events
// ("audit:read").
const QRDBPermissionAuditRead = qrdb.PermissionAuditRead

// Identity and permission helpers: the identity bound to a request context,
// and the resource and action halves of a "resource:action" permission.
var (
	QRDBIdentityFromContext = qrdb.IdentityFromContext
	QRDBWithIdentity        = qrdb.WithIdentity
	QRDBPermissionResource  = qrdb.PermissionResource
	QRDBPermissionAction    = qrdb.PermissionAction
)

// WithIdentity binds the caller identity every KMS call takes its tenant from.
var WithIdentity = qrdb.WithIdentity

// Seal strategy ID constants are exported from the xkms SDK's seal.go
// (StrategyTPM2/PKCS11/AWSKMS/GCPKMS/AzureKV/Vault/Shamir/Passphrase). The
// former QRDBStrategy* re-exports here were redundant and unused; removed.

// QRDBDefaultQuorumTTL is the default time-to-live for a Shamir quorum session.
const QRDBDefaultQuorumTTL = qrdb.DefaultQuorumTTL

// Seal constructors.
var (
	QRDBNewStorageBarrier         = qrdb.NewStorageBarrier
	QRDBNewBarrierRegistry        = qrdb.NewBarrierRegistry
	QRDBNewTenantBarrier          = qrdb.NewTenantBarrier
	QRDBNewMemoryBackend          = qrdb.NewMemoryBackend
	QRDBNewNamespacedBackend      = qrdb.NewNamespacedBackend
	QRDBNewShamirStrategy         = qrdb.NewShamirStrategy
	QRDBNewSoftwareStrategy       = qrdb.NewSoftwareStrategy
	QRDBNewSealStore              = qrdb.NewSealStore
	QRDBNewStorageAdapter         = qrdb.NewStorageAdapter
	QRDBNewInvocationCounter      = qrdb.NewInvocationCounter
	QRDBNewNonceTracker           = qrdb.NewNonceTracker
	QRDBNewSoftwareAEADProvider   = qrdb.NewSoftwareAEADProvider
	QRDBDefaultEpochBarrierConfig = qrdb.DefaultEpochBarrierConfig
)

// ==========================================================================
// Seal error types (from types_seal_errors.go)
// ==========================================================================

// Seal sentinel errors.
var (
	QRDBErrSealed                      = qrdb.ErrSealed
	QRDBErrAlreadyUnsealed             = qrdb.ErrAlreadyUnsealed
	QRDBErrAlreadyInitialized          = qrdb.ErrAlreadyInitialized
	QRDBErrNotInitialized              = qrdb.ErrNotInitialized
	QRDBErrInvalidCredentials          = qrdb.ErrInvalidCredentials
	QRDBErrNoAvailableStrategy         = qrdb.ErrNoAvailableStrategy
	QRDBErrStrategyNotFound            = qrdb.ErrStrategyNotFound
	QRDBErrStrategyMismatch            = qrdb.ErrStrategyMismatch
	QRDBErrCorruptRootKey              = qrdb.ErrCorruptRootKey
	QRDBErrNilSealedData               = qrdb.ErrNilSealedData
	QRDBErrEncryptorNotAvailable       = qrdb.ErrEncryptorNotAvailable
	QRDBErrHardwareEncryptorRequired   = qrdb.ErrHardwareEncryptorRequired
	QRDBErrShamirNotConfigured         = qrdb.ErrShamirNotConfigured
	QRDBErrShamirThresholdInvalid      = qrdb.ErrShamirThresholdInvalid
	QRDBErrShamirDuplicateShare        = qrdb.ErrShamirDuplicateShare
	QRDBErrShamirQuorumExpired         = qrdb.ErrShamirQuorumExpired
	QRDBErrShamirQuorumIncomplete      = qrdb.ErrShamirQuorumIncomplete
	QRDBErrShamirCombineFailed         = qrdb.ErrShamirCombineFailed
	QRDBErrShamirShareNotFound         = qrdb.ErrShamirShareNotFound
	QRDBErrShamirVerificationFailed    = qrdb.ErrShamirVerificationFailed
	QRDBErrShamirNoSharesFound         = qrdb.ErrShamirNoSharesFound
	QRDBErrShamirStorageFailed         = qrdb.ErrShamirStorageFailed
	QRDBErrShamirNilStorage            = qrdb.ErrShamirNilStorage
	QRDBErrShamirSplitFailed           = qrdb.ErrShamirSplitFailed
	QRDBErrShamirSerializationFailed   = qrdb.ErrShamirSerializationFailed
	QRDBErrNilSealedBackend            = qrdb.ErrNilSealedBackend
	QRDBErrSecretNotFound              = qrdb.ErrSecretNotFound
	QRDBErrInvalidSecretName           = qrdb.ErrInvalidSecretName
	QRDBErrResealFailed                = qrdb.ErrResealFailed
	QRDBErrRootTokenVerificationFailed = qrdb.ErrRootTokenVerificationFailed
	QRDBErrTenantNotFound              = qrdb.ErrTenantNotFound
	QRDBErrTenantAlreadyExists         = qrdb.ErrTenantAlreadyExists
	QRDBErrEmptyTenantID               = qrdb.ErrEmptyTenantID
	QRDBErrNilSystemBarrier            = qrdb.ErrNilSystemBarrier
	QRDBErrTenantSealed                = qrdb.ErrTenantSealed
	QRDBErrTenantAlreadyInitialized    = qrdb.ErrTenantAlreadyInitialized
	QRDBErrTenantNotInitialized        = qrdb.ErrTenantNotInitialized
	QRDBErrTenantAlreadyUnsealed       = qrdb.ErrTenantAlreadyUnsealed
	QRDBErrNoStrategy                  = qrdb.ErrNoStrategy
	QRDBErrNilStorageBackend           = qrdb.ErrNilStorageBackend
	QRDBErrInvalidPassphrase           = qrdb.ErrInvalidPassphrase
	QRDBErrSealStoreSecretNotFound     = qrdb.ErrSealStoreSecretNotFound
	QRDBErrSealStoreBarrierSealed      = qrdb.ErrSealStoreBarrierSealed
	QRDBErrInvocationLimitExceeded     = qrdb.ErrInvocationLimitExceeded
	QRDBErrNonceReuse                  = qrdb.ErrNonceReuse
)

// Seal error types.
type (
	QRDBSealGetError               = qrdb.SealGetError
	QRDBSealPutError               = qrdb.SealPutError
	QRDBSealStoreError             = qrdb.SealStoreError
	QRDBSealInvalidShareError      = qrdb.SealInvalidShareError
	QRDBSealBarrierSealedError     = qrdb.SealBarrierSealedError
	QRDBSealDEKDerivationError     = qrdb.SealDEKDerivationError
	QRDBSealInvalidConfigError     = qrdb.SealInvalidConfigError
	QRDBSealTenantDEKNotFoundError = qrdb.SealTenantDEKNotFoundError
)

// ==========================================================================
// System types (from types_system.go)
// ==========================================================================

// QRDBOpenSSLConfig holds parsed OpenSSL configuration from the host system.
type QRDBOpenSSLConfig = qrdb.OpenSSLConfig

// QRDBLoadOpenSSLConfig reads and parses the system OpenSSL configuration.
var QRDBLoadOpenSSLConfig = qrdb.LoadOpenSSLConfig

// The DAO, database manager/service, and time-series re-exports formerly
// below this line (QRDBKVStore, QRDBAtomicKVStore, QRDBEntity,
// QRDBGenericDAO, QRDBManager, QRDBDatabaseServicer, QRDBTimeSeriesStorage,
// and their siblings) were the qrdb database-plane surface. go-xkms MUST NOT
// re-export it (handbook 00-ownership-and-sdk-boundary.md L5); consumers
// that need it import github.com/jeremyhahn/go-qrdb/sdk/go directly.
