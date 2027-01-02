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

// Package appraisal is the SDK surface of the go-xkms attestation appraisal
// (pkg/attestation/appraisal): host and container evidence appraisal, the
// launch-log appraisal and launch approval, the measurement log and the
// attestation results store. Every name is an alias of, or the very same
// value as, its pkg/attestation/appraisal counterpart, so a host
// (go-quicbaas, go-trusted-platform) links the appraisal without the
// go-xkms client transports or any server-only package.
package appraisal

import (
	xkmsappraisal "github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
)

// The appraiser and its options.
type (
	Appraiser                      = xkmsappraisal.Appraiser
	Option                         = xkmsappraisal.Option
	TenantEndorsementIntermediates = xkmsappraisal.TenantEndorsementIntermediates
)

var (
	NewAppraiser                = xkmsappraisal.NewAppraiser
	WithClock                   = xkmsappraisal.WithClock
	WithEndorsementIntermediate = xkmsappraisal.WithEndorsementIntermediate
	WithFormats                 = xkmsappraisal.WithFormats
	WithLaunchRegisters         = xkmsappraisal.WithLaunchRegisters
	WithPlatformRoots           = xkmsappraisal.WithPlatformRoots
	WithResultIssuer            = xkmsappraisal.WithResultIssuer
	WithResults                 = xkmsappraisal.WithResults
	WithSigningKeySource        = xkmsappraisal.WithSigningKeySource

	WithTenantEndorsementIntermediates = xkmsappraisal.WithTenantEndorsementIntermediates

	// WithPlacementKeys sets the cached provider keys a request's
	// ProviderDocument is verified with.
	WithPlacementKeys = xkmsappraisal.WithPlacementKeys
)

// The appraisal store: endorsements, reference values and signing-key
// bindings.
type (
	Store                          = xkmsappraisal.Store
	StoreConfig                    = xkmsappraisal.StoreConfig
	Endorsement                    = xkmsappraisal.Endorsement
	EndorsementKind                = xkmsappraisal.EndorsementKind
	PutEndorsementRequest          = xkmsappraisal.PutEndorsementRequest
	ListEndorsementsRequest        = xkmsappraisal.ListEndorsementsRequest
	ListEndorsementsResponse       = xkmsappraisal.ListEndorsementsResponse
	DeleteEndorsementRequest       = xkmsappraisal.DeleteEndorsementRequest
	ReferenceValues                = xkmsappraisal.ReferenceValues
	PutReferenceValuesRequest      = xkmsappraisal.PutReferenceValuesRequest
	GetReferenceValuesRequest      = xkmsappraisal.GetReferenceValuesRequest
	ListReferenceValuesResponse    = xkmsappraisal.ListReferenceValuesResponse
	DeleteReferenceValuesRequest   = xkmsappraisal.DeleteReferenceValuesRequest
	SigningKeyBinding              = xkmsappraisal.SigningKeyBinding
	SetSigningKeyBindingRequest    = xkmsappraisal.SetSigningKeyBindingRequest
	GetSigningKeyBindingRequest    = xkmsappraisal.GetSigningKeyBindingRequest
	ListSigningKeyBindingsResponse = xkmsappraisal.ListSigningKeyBindingsResponse
	DeleteSigningKeyBindingRequest = xkmsappraisal.DeleteSigningKeyBindingRequest
	ResolveSigningKeyRequest       = xkmsappraisal.ResolveSigningKeyRequest
	ResultIssuer                   = xkmsappraisal.ResultIssuer
	SignReleaseCoRIMRequest        = xkmsappraisal.SignReleaseCoRIMRequest
	SignReleaseCoRIMResponse       = xkmsappraisal.SignReleaseCoRIMResponse
	SigningKeyResolution           = xkmsappraisal.SigningKeyResolution
	SigningKeySource               = xkmsappraisal.SigningKeySource
	TenantSigningKeys              = xkmsappraisal.TenantSigningKeys
)

var (
	LayerResultID      = xkmsappraisal.LayerResultID
	NewStore           = xkmsappraisal.NewStore
	ValidateName       = xkmsappraisal.ValidateName
	ValidateRepository = xkmsappraisal.ValidateRepository
)

const (
	DatabaseName               = xkmsappraisal.DatabaseName
	ReleaseSigningKeyID        = xkmsappraisal.ReleaseSigningKeyID
	EndorsementAKRoot          = xkmsappraisal.EndorsementAKRoot
	EndorsementReferenceSigner = xkmsappraisal.EndorsementReferenceSigner
	EndorsementAndroidRoot     = xkmsappraisal.EndorsementAndroidRoot
	EndorsementEKRoot          = xkmsappraisal.EndorsementEKRoot
)

// Quote, host and container appraisal.
type (
	AppraiseQuoteRequest = xkmsappraisal.AppraiseQuoteRequest
	AttestationResult    = xkmsappraisal.AttestationResult
	AppraisalCheck       = xkmsappraisal.AppraisalCheck
	AppraisalOutcome     = xkmsappraisal.AppraisalOutcome
	HostEvidence         = xkmsappraisal.HostEvidence
	HostAppraisal        = xkmsappraisal.HostAppraisal
	ContainerEvidence    = xkmsappraisal.ContainerEvidence
	PCRDivergence        = xkmsappraisal.PCRDivergence
	IMAMeasurements      = xkmsappraisal.IMAMeasurements
	StageClaim           = xkmsappraisal.StageClaim
	StageList            = xkmsappraisal.StageList

	// Placement is what a provider's signed identity document says about
	// where the instance runs; it never changes the verdict.
	Placement = xkmsappraisal.Placement
)

const (
	AppraisalPass    = xkmsappraisal.AppraisalPass
	AppraisalForged  = xkmsappraisal.AppraisalForged
	AppraisalAbsent  = xkmsappraisal.AppraisalAbsent
	AppraisalSkipped = xkmsappraisal.AppraisalSkipped

	AppraisalCheckAKCertificate = xkmsappraisal.AppraisalCheckAKCertificate
	AppraisalCheckQuote         = xkmsappraisal.AppraisalCheckQuote
	AppraisalCheckEventLog      = xkmsappraisal.AppraisalCheckEventLog
	AppraisalCheckBaseline      = xkmsappraisal.AppraisalCheckBaseline
	AppraisalCheckAndroidKey    = xkmsappraisal.AppraisalCheckAndroidKey
	AppraisalCheckEKCertificate = xkmsappraisal.AppraisalCheckEKCertificate
	AppraisalCheckLaunchLog     = xkmsappraisal.AppraisalCheckLaunchLog
	AppraisalCheckIMALog        = xkmsappraisal.AppraisalCheckIMALog

	// The classes of a boot-stage claim.
	StageMeasured = xkmsappraisal.StageMeasured
	StageEndorsed = xkmsappraisal.StageEndorsed
	StageAbsent   = xkmsappraisal.StageAbsent
	StageUnlisted = xkmsappraisal.StageUnlisted
	// StageUnclassified is an event of a PC or UEFI log that nothing
	// authenticated places in a stage.
	StageUnclassified = xkmsappraisal.StageUnclassified

	// The stage names of a PC or UEFI log's claims.
	UEFIStageFirstMeasurement    = xkmsappraisal.UEFIStageFirstMeasurement
	UEFIStageFirmware            = xkmsappraisal.UEFIStageFirmware
	UEFIStageOptionROM           = xkmsappraisal.UEFIStageOptionROM
	UEFIStageSecureBoot          = xkmsappraisal.UEFIStageSecureBoot
	UEFIStagePlatformKey         = xkmsappraisal.UEFIStagePlatformKey
	UEFIStageKeyExchangeKey      = xkmsappraisal.UEFIStageKeyExchangeKey
	UEFIStageSignatureDB         = xkmsappraisal.UEFIStageSignatureDB
	UEFIStageForbiddenDB         = xkmsappraisal.UEFIStageForbiddenDB
	UEFIStageSecureBootConfig    = xkmsappraisal.UEFIStageSecureBootConfig
	UEFIStageSecureBootAuthority = xkmsappraisal.UEFIStageSecureBootAuthority
	UEFIStageUnifiedKernelImage  = xkmsappraisal.UEFIStageUnifiedKernelImage
	UEFIStageSectionPrefix       = xkmsappraisal.UEFIStageSectionPrefix
	UEFIStagePCRPolicySigner     = xkmsappraisal.UEFIStagePCRPolicySigner
	UEFIStageKernel              = xkmsappraisal.UEFIStageKernel
	UEFIStageCommandLine         = xkmsappraisal.UEFIStageCommandLine
	UEFIStageInitrd              = xkmsappraisal.UEFIStageInitrd

	BaselineSourceSigned = xkmsappraisal.BaselineSourceSigned
	EvidenceRefusedCode  = xkmsappraisal.EvidenceRefusedCode
)

// Container launch: trust levels, launch policy and approval.
type (
	TrustLevel             = xkmsappraisal.TrustLevel
	LaunchPolicy           = xkmsappraisal.LaunchPolicy
	LaunchNotApprovedError = xkmsappraisal.LaunchNotApprovedError
)

const (
	TrustLevelDefault  = xkmsappraisal.TrustLevelDefault
	TrustLevelNone     = xkmsappraisal.TrustLevelNone
	TrustLevelPinned   = xkmsappraisal.TrustLevelPinned
	TrustLevelMeasured = xkmsappraisal.TrustLevelMeasured
	TrustLevelAttested = xkmsappraisal.TrustLevelAttested
)

// The measurement log of measured container launches.
type (
	MeasurementLog      = xkmsappraisal.MeasurementLog
	MeasurementLogEntry = xkmsappraisal.MeasurementLogEntry
	MeasurementLogError = xkmsappraisal.MeasurementLogError
)

const (
	MeasurementLogLaunch = xkmsappraisal.MeasurementLogLaunch
	MeasurementLogAnchor = xkmsappraisal.MeasurementLogAnchor
)

var (
	NewMeasurementLog       = xkmsappraisal.NewMeasurementLog
	ReplayMeasurementLog    = xkmsappraisal.ReplayMeasurementLog
	VerifyMeasurementLog    = xkmsappraisal.VerifyMeasurementLog
	LaunchMeasurementRecord = xkmsappraisal.LaunchMeasurementRecord
	CheckIMALogAcknowledged = xkmsappraisal.CheckIMALogAcknowledged
)

// The launch log's evidence format: its name and the format registry entry
// a host registers so an Appraiser given its own registry (WithFormats)
// still appraises the launch log.
const LaunchLogFormat = xkmsappraisal.LaunchLogFormat

var LaunchLogEntry = xkmsappraisal.LaunchLogEntry

// Attestation results recording.
type (
	Results           = xkmsappraisal.Results
	ResultRecord      = xkmsappraisal.ResultRecord
	QuoteClock        = xkmsappraisal.QuoteClock
	ResultStore       = xkmsappraisal.ResultStore
	AtomicResultStore = xkmsappraisal.AtomicResultStore
	DAOResultStore    = xkmsappraisal.DAOResultStore
	LaunchEntry       = xkmsappraisal.LaunchEntry
	PolicyException   = xkmsappraisal.PolicyException
)

var (
	NewResults         = xkmsappraisal.NewResults
	NewDAOResultStore  = xkmsappraisal.NewDAOResultStore
	AttestationSubject = xkmsappraisal.AttestationSubject
)

// The result format this code writes, the platform class of a TPM quote
// appraisal, the policy exception of an allow-unsigned launch and the
// launch coverage of a result.
const (
	ResultFormatVersion          = xkmsappraisal.ResultFormatVersion
	PlatformClassTPM             = xkmsappraisal.PlatformClassTPM
	PolicyExceptionAllowUnsigned = xkmsappraisal.PolicyExceptionAllowUnsigned
	LaunchCoverageUnproven       = xkmsappraisal.LaunchCoverageUnproven
	LaunchCoverageSinceReset     = xkmsappraisal.LaunchCoverageSinceReset
	LaunchCoverageSinceBoot      = xkmsappraisal.LaunchCoverageSinceBoot
)

// Typed errors.
type (
	ConfigError                  = xkmsappraisal.ConfigError
	NameError                    = xkmsappraisal.NameError
	TenantError                  = xkmsappraisal.TenantError
	StoreError                   = xkmsappraisal.StoreError
	RecordNotFoundError          = xkmsappraisal.RecordNotFoundError
	EndorsementInvalidError      = xkmsappraisal.EndorsementInvalidError
	ReferenceValuesRejectedError = xkmsappraisal.ReferenceValuesRejectedError
	ReferenceBankUncoveredError  = xkmsappraisal.ReferenceBankUncoveredError
	HostAppraisalError           = xkmsappraisal.HostAppraisalError
	HostAppraisalFailure         = xkmsappraisal.HostAppraisalFailure
	QuoteBindingError            = xkmsappraisal.QuoteBindingError
	QuotedPCRDigestMismatchError = xkmsappraisal.QuotedPCRDigestMismatchError
	PCRBankUnavailableError      = xkmsappraisal.PCRBankUnavailableError
	RepositoryError              = xkmsappraisal.RepositoryError
	SigningKeyError              = xkmsappraisal.SigningKeyError
	SignerRefusedError           = xkmsappraisal.SignerRefusedError
	AKIntermediateError          = xkmsappraisal.AKIntermediateError
	EvidenceRefusedError         = xkmsappraisal.EvidenceRefusedError
	RemoteEvidenceRefusedError   = xkmsappraisal.RemoteEvidenceRefusedError
)

// Sentinel errors, the very values pkg/attestation/appraisal returns, so
// errors.Is matches either name.
var (
	ErrNilRequest                  = xkmsappraisal.ErrNilRequest
	ErrInvalidName                 = xkmsappraisal.ErrInvalidName
	ErrInvalidConfig               = xkmsappraisal.ErrInvalidConfig
	ErrInvalidTenant               = xkmsappraisal.ErrInvalidTenant
	ErrStoreUnavailable            = xkmsappraisal.ErrStoreUnavailable
	ErrRecordNotFound              = xkmsappraisal.ErrRecordNotFound
	ErrEndorsementInvalid          = xkmsappraisal.ErrEndorsementInvalid
	ErrReferenceValuesRejected     = xkmsappraisal.ErrReferenceValuesRejected
	ErrReferenceBankUncovered      = xkmsappraisal.ErrReferenceBankUncovered
	ErrHostNotVerified             = xkmsappraisal.ErrHostNotVerified
	ErrPCRMismatch                 = xkmsappraisal.ErrPCRMismatch
	ErrQuoteNotBound               = xkmsappraisal.ErrQuoteNotBound
	ErrQuotedPCRDigestMismatch     = xkmsappraisal.ErrQuotedPCRDigestMismatch
	ErrPCRBankUnavailable          = xkmsappraisal.ErrPCRBankUnavailable
	ErrInvalidRepository           = xkmsappraisal.ErrInvalidRepository
	ErrInvalidSigningKey           = xkmsappraisal.ErrInvalidSigningKey
	ErrSigningKeyRefused           = xkmsappraisal.ErrSigningKeyRefused
	ErrInvalidAKIntermediate       = xkmsappraisal.ErrInvalidAKIntermediate
	ErrEvidenceRefused             = xkmsappraisal.ErrEvidenceRefused
	ErrResultsConfig               = xkmsappraisal.ErrResultsConfig
	ErrResultContended             = xkmsappraisal.ErrResultContended
	ErrMeasurementRegisterNotReset = xkmsappraisal.ErrMeasurementRegisterNotReset
	ErrIMALogIgnored               = xkmsappraisal.ErrIMALogIgnored
	ErrIMALogVerdictContradicted   = xkmsappraisal.ErrIMALogVerdictContradicted
	ErrResultExists                = xkmsappraisal.ErrResultExists
	ErrResultKeepNotAtomic         = xkmsappraisal.ErrResultKeepNotAtomic
	ErrUnsupportedResultFormat     = xkmsappraisal.ErrUnsupportedResultFormat
)
