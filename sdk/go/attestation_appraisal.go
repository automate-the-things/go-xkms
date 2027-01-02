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
	pkgtransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
)

// The attestation Verifier: appraisal of TPM evidence against a tenant's
// endorsements and signed reference values (pkg/attestation/appraisal). The
// Appraiser keeps its records per tenant in a qrdb DAO store:
//
//	store, _ := xkms.NewAttestationAppraisalStore(xkms.AttestationAppraisalStoreConfig{DAOs: daos})
//	appraiser, _ := xkms.NewAttestationAppraiser(store)
//	service.SetAttestationAppraiser(appraiser)
//
// The service verbs scope every call to the caller's tenant. An embedder
// that appraises in-process, such as a container runtime, calls the
// Appraiser with the tenant directly.

// AttestationAppraisalService is a server's attestation Verifier: the verbs
// above, called over a Client's transport and scoped to the caller's tenant.
// NewAttestationVerifier is the in-process X.509 chain verifier; this is the
// remote one. Every Client carries it, so call the verbs on the Client.
type AttestationAppraisalService = pkgtransport.AttestationAppraisalService

// AttestationAppraiser appraises TPM quotes, hosts and containers against a
// tenant's endorsements and reference values.
type AttestationAppraiser = appraisal.Appraiser

// AttestationAppraiserOption configures an AttestationAppraiser.
type AttestationAppraiserOption = appraisal.Option

// NewAttestationAppraiser constructs an AttestationAppraiser over a store.
var NewAttestationAppraiser = appraisal.NewAppraiser

// WithAttestationAppraiserClock sets the clock the Appraiser stamps records
// and results with.
var WithAttestationAppraiserClock = appraisal.WithClock

// WithAttestationSigningKeySource sets the source of the public keys that
// verify a repository's signatures; an XKMSService is one.
var WithAttestationSigningKeySource = appraisal.WithSigningKeySource

// WithAttestationPlatformRoots makes the platform trust-root store
// authoritative over ak-root endorsements: a root it holds in quarantine
// anchors no attestation key. Pass the service's TrustRootStore.
var WithAttestationPlatformRoots = appraisal.WithPlatformRoots

// WithAttestationEndorsementIntermediate sets the endorsement intermediate:
// an EK certificate under it makes the result root.class platform-rooted.
var WithAttestationEndorsementIntermediate = appraisal.WithEndorsementIntermediate

// AttestationTenantEndorsementIntermediates finds the endorsement
// intermediates of a tenant's own CA: an EK certificate under one is
// platform-rooted, never hardware-rooted.
type AttestationTenantEndorsementIntermediates = appraisal.TenantEndorsementIntermediates

// WithAttestationTenantEndorsementIntermediates sets the source of the
// tenant endorsement intermediates.
var WithAttestationTenantEndorsementIntermediates = appraisal.WithTenantEndorsementIntermediates

// AttestationResultIssuer signs the per-layer attestation results of an
// appraisal.
type AttestationResultIssuer = appraisal.ResultIssuer

// WithAttestationResultIssuer makes the Appraiser issue signed per-layer
// attestation results after each quote appraisal.
var WithAttestationResultIssuer = appraisal.WithResultIssuer

// WithAttestationLaunchRegisters names the registers a container runtime
// extends at launch; a quote appraisal replays a submitted launch log to
// each, and without them a submitted log proves no launch.
var WithAttestationLaunchRegisters = appraisal.WithLaunchRegisters

// WithAttestationPlacementKeys sets the cached provider keys a request's
// ProviderDocument is verified with.
var WithAttestationPlacementKeys = appraisal.WithPlacementKeys

// WithAttestationFormats sets the format registry whose entries' root
// purposes are, beside reference-signer, the endorsement kinds the
// appraiser stores; without it the shipped formats' root purposes are.
var WithAttestationFormats = appraisal.WithFormats

// AttestationAppraisalStore persists endorsements and reference values per
// tenant through a qrdb DAO.
type AttestationAppraisalStore = appraisal.Store

// AttestationAppraisalStoreConfig is the DAO factory of an
// AttestationAppraisalStore.
type AttestationAppraisalStoreConfig = appraisal.StoreConfig

// NewAttestationAppraisalStore constructs an AttestationAppraisalStore.
var NewAttestationAppraisalStore = appraisal.NewStore

// ValidateAttestationName applies the store's record-name rule.
var ValidateAttestationName = appraisal.ValidateName

// ValidateAttestationRepository applies the signing-key binding's repository
// rule.
var ValidateAttestationRepository = appraisal.ValidateRepository

// AttestationAppraisalDatabase is the qrdb database the store keeps its
// records in.
const AttestationAppraisalDatabase = appraisal.DatabaseName

// Endorsements: the trust anchors of a tenant's appraisals.
type (
	// AttestationEndorsement is a stored trust anchor.
	AttestationEndorsement = appraisal.Endorsement
	// AttestationEndorsementKind says what an endorsement anchors.
	AttestationEndorsementKind = appraisal.EndorsementKind
	// PutAttestationEndorsementRequest stores an endorsement.
	PutAttestationEndorsementRequest = appraisal.PutEndorsementRequest
	// ListAttestationEndorsementsRequest filters endorsements by kind.
	ListAttestationEndorsementsRequest = appraisal.ListEndorsementsRequest
	// ListAttestationEndorsementsResponse holds the listed endorsements.
	ListAttestationEndorsementsResponse = appraisal.ListEndorsementsResponse
	// DeleteAttestationEndorsementRequest names the endorsement to remove.
	DeleteAttestationEndorsementRequest = appraisal.DeleteEndorsementRequest
)

const (
	// AttestationEndorsementAKRoot anchors attestation-key certificates.
	AttestationEndorsementAKRoot = appraisal.EndorsementAKRoot
	// AttestationEndorsementReferenceSigner anchors signed CoRIM reference
	// values.
	AttestationEndorsementReferenceSigner = appraisal.EndorsementReferenceSigner
	// AttestationEndorsementAndroidRoot anchors Android key attestation chains.
	AttestationEndorsementAndroidRoot = appraisal.EndorsementAndroidRoot
	// AttestationEndorsementEKRoot anchors TPM endorsement-key certificates.
	AttestationEndorsementEKRoot = appraisal.EndorsementEKRoot
)

// Reference values: the signed baselines evidence is compared against.
type (
	// AttestationReferenceValues are stored reference values.
	AttestationReferenceValues = appraisal.ReferenceValues
	// PutAttestationReferenceValuesRequest stores a signed CoRIM.
	PutAttestationReferenceValuesRequest = appraisal.PutReferenceValuesRequest
	// GetAttestationReferenceValuesRequest names the reference values to read.
	GetAttestationReferenceValuesRequest = appraisal.GetReferenceValuesRequest
	// ListAttestationReferenceValuesResponse holds the listed reference values.
	ListAttestationReferenceValuesResponse = appraisal.ListReferenceValuesResponse
	// DeleteAttestationReferenceValuesRequest names the reference values to
	// remove.
	DeleteAttestationReferenceValuesRequest = appraisal.DeleteReferenceValuesRequest
)

// Signing keys: the tenant release key signs every repository's images and
// CoRIM unless a binding names another of the tenant's keys for it.
type (
	// AttestationSigningKeyBinding names the key that signs a repository.
	AttestationSigningKeyBinding = appraisal.SigningKeyBinding
	// SetAttestationSigningKeyBindingRequest binds a repository to a key.
	SetAttestationSigningKeyBindingRequest = appraisal.SetSigningKeyBindingRequest
	// GetAttestationSigningKeyBindingRequest names a repository's binding.
	GetAttestationSigningKeyBindingRequest = appraisal.GetSigningKeyBindingRequest
	// ListAttestationSigningKeyBindingsResponse holds the listed bindings.
	ListAttestationSigningKeyBindingsResponse = appraisal.ListSigningKeyBindingsResponse
	// DeleteAttestationSigningKeyBindingRequest names the binding to remove.
	DeleteAttestationSigningKeyBindingRequest = appraisal.DeleteSigningKeyBindingRequest
	// ResolveAttestationSigningKeyRequest names the repository to resolve.
	ResolveAttestationSigningKeyRequest = appraisal.ResolveSigningKeyRequest
	// AttestationSigningKeyResolution is the key that signs a repository.
	AttestationSigningKeyResolution = appraisal.SigningKeyResolution
	// AttestationSigningKeySource returns the public half of a tenant key.
	AttestationSigningKeySource = appraisal.SigningKeySource
	// AttestationTenantSigningKeys resolves the keys of one tenant's
	// repositories; it is an ImageSigningKeyResolver.
	AttestationTenantSigningKeys = appraisal.TenantSigningKeys
)

// AttestationReleaseSigningKeyID is the key ID of a tenant's release signing
// key.
const AttestationReleaseSigningKeyID = appraisal.ReleaseSigningKeyID

// Release signing: XKMSService.SignReleaseCoRIM signs an unsigned CoRIM with
// a repository's signing key through its backend crypto.Signer.
type (
	// SignReleaseCoRIMRequest names the repository and the unsigned CoRIM.
	SignReleaseCoRIMRequest = appraisal.SignReleaseCoRIMRequest
	// SignReleaseCoRIMResponse is the signed CoRIM and the key that signed it.
	SignReleaseCoRIMResponse = appraisal.SignReleaseCoRIMResponse
)

// A release CoRIM is signed by the server with the repository's key through
// Client.SignReleaseCoRIM; the SDK exports no local signer.
var (
	// ErrCoRIMUnsupportedKey reports a signer key COSE cannot sign with.
	ErrCoRIMUnsupportedKey = refvalue.ErrUnsupportedKey
	// ErrCoRIMSign reports a failure of the signer itself.
	ErrCoRIMSign = refvalue.ErrSign
)

// Appraisal: evidence in, an attestation result out.
type (
	// AppraiseAttestationQuoteRequest is a TPM quote and the reference values
	// to appraise it against.
	AppraiseAttestationQuoteRequest = appraisal.AppraiseQuoteRequest
	// AttestationAppraisalResult is the outcome of appraising a quote.
	AttestationAppraisalResult = appraisal.AttestationResult
	// AttestationAppraisalCheck is one check's outcome in a result.
	AttestationAppraisalCheck = appraisal.AppraisalCheck
	// AttestationStageList is a layer's boot stages in a result.
	AttestationStageList = appraisal.StageList
	// AttestationStageClaim is one boot stage in a result.
	AttestationStageClaim = appraisal.StageClaim
	// AttestationAppraisalOutcome is a check's outcome.
	AttestationAppraisalOutcome = appraisal.AppraisalOutcome
	// AttestationHostEvidence is a host's quote, PCRs and AK certificate.
	AttestationHostEvidence = appraisal.HostEvidence
	// AttestationHostAppraisal is a verified host's appraisal.
	AttestationHostAppraisal = appraisal.HostAppraisal
	// AttestationContainerEvidence is a container launch's host evidence and
	// the launch PCRs it measured into.
	AttestationContainerEvidence = appraisal.ContainerEvidence
	// AttestationPCRDivergence is a quoted PCR the reference values do not
	// admit.
	AttestationPCRDivergence = appraisal.PCRDivergence
	// AttestationPlacement is what a request's ProviderDocument says about
	// where the instance runs.
	AttestationPlacement = appraisal.Placement
)

const (
	// AttestationAppraisalPass reports evidence present and verified.
	AttestationAppraisalPass = appraisal.AppraisalPass
	// AttestationAppraisalForged reports evidence present and wrong.
	AttestationAppraisalForged = appraisal.AppraisalForged
	// AttestationAppraisalAbsent reports a check that could not run.
	AttestationAppraisalAbsent = appraisal.AppraisalAbsent
	// AttestationAppraisalSkipped reports optional evidence not sent.
	AttestationAppraisalSkipped = appraisal.AppraisalSkipped
)

// Classes an AttestationStageClaim carries.
const (
	// AttestationStageMeasured reports a stage found in the event log.
	AttestationStageMeasured = appraisal.StageMeasured
	// AttestationStageEndorsed reports a stage covered by the hardware root.
	AttestationStageEndorsed = appraisal.StageEndorsed
	// AttestationStageAbsent reports a listed stage not found.
	AttestationStageAbsent = appraisal.StageAbsent
	// AttestationStageUnlisted reports an event no stage names.
	AttestationStageUnlisted = appraisal.StageUnlisted
	// AttestationStageUnclassified reports an event of a PC or UEFI log that
	// nothing authenticated places in a stage.
	AttestationStageUnclassified = appraisal.StageUnclassified
)

// Stage names of the claims a PC or UEFI platform's log makes.
const (
	AttestationUEFIStageFirstMeasurement    = appraisal.UEFIStageFirstMeasurement
	AttestationUEFIStageFirmware            = appraisal.UEFIStageFirmware
	AttestationUEFIStageOptionROM           = appraisal.UEFIStageOptionROM
	AttestationUEFIStageSecureBoot          = appraisal.UEFIStageSecureBoot
	AttestationUEFIStagePlatformKey         = appraisal.UEFIStagePlatformKey
	AttestationUEFIStageKeyExchangeKey      = appraisal.UEFIStageKeyExchangeKey
	AttestationUEFIStageSignatureDB         = appraisal.UEFIStageSignatureDB
	AttestationUEFIStageForbiddenDB         = appraisal.UEFIStageForbiddenDB
	AttestationUEFIStageSecureBootConfig    = appraisal.UEFIStageSecureBootConfig
	AttestationUEFIStageSecureBootAuthority = appraisal.UEFIStageSecureBootAuthority
	AttestationUEFIStageUnifiedKernelImage  = appraisal.UEFIStageUnifiedKernelImage
	AttestationUEFIStageSectionPrefix       = appraisal.UEFIStageSectionPrefix
	AttestationUEFIStagePCRPolicySigner     = appraisal.UEFIStagePCRPolicySigner
	AttestationUEFIStageKernel              = appraisal.UEFIStageKernel
	AttestationUEFIStageCommandLine         = appraisal.UEFIStageCommandLine
	AttestationUEFIStageInitrd              = appraisal.UEFIStageInitrd
)

// Check names an AttestationAppraisalCheck carries.
const (
	// AttestationAppraisalCheckAKCertificate names the AK certificate check.
	AttestationAppraisalCheckAKCertificate = appraisal.AppraisalCheckAKCertificate
	// AttestationAppraisalCheckQuote names the quote check.
	AttestationAppraisalCheckQuote = appraisal.AppraisalCheckQuote
	// AttestationAppraisalCheckEventLog names the event log check.
	AttestationAppraisalCheckEventLog = appraisal.AppraisalCheckEventLog
	// AttestationAppraisalCheckBaseline names the baseline check.
	AttestationAppraisalCheckBaseline = appraisal.AppraisalCheckBaseline
	// AttestationAppraisalCheckAndroidKey names the Android key attestation check.
	AttestationAppraisalCheckAndroidKey = appraisal.AppraisalCheckAndroidKey
	// AttestationAppraisalCheckEKCertificate names the EK certificate check.
	AttestationAppraisalCheckEKCertificate = appraisal.AppraisalCheckEKCertificate
	// AttestationBaselineSourceSigned is the baseline source of a result
	// appraised against signed reference values.
	AttestationBaselineSourceSigned = appraisal.BaselineSourceSigned
)

// Typed errors of the Verifier. Match the sentinels with errors.Is and the
// types with errors.As.
type (
	AttestationAppraisalConfigError         = appraisal.ConfigError
	AttestationAppraisalNameError           = appraisal.NameError
	AttestationAppraisalTenantError         = appraisal.TenantError
	AttestationAppraisalStoreError          = appraisal.StoreError
	AttestationRecordNotFoundError          = appraisal.RecordNotFoundError
	AttestationEndorsementInvalidError      = appraisal.EndorsementInvalidError
	AttestationReferenceValuesRejectedError = appraisal.ReferenceValuesRejectedError
	AttestationReferenceBankUncoveredError  = appraisal.ReferenceBankUncoveredError
	AttestationHostAppraisalError           = appraisal.HostAppraisalError
	AttestationHostAppraisalFailure         = appraisal.HostAppraisalFailure
	AttestationQuoteBindingError            = appraisal.QuoteBindingError
	AttestationQuotedPCRDigestMismatchError = appraisal.QuotedPCRDigestMismatchError
	AttestationPCRBankUnavailableError      = appraisal.PCRBankUnavailableError
	AttestationRepositoryError              = appraisal.RepositoryError
	AttestationSigningKeyError              = appraisal.SigningKeyError
	AttestationSignerRefusedError           = appraisal.SignerRefusedError
	AttestationAKIntermediateError          = appraisal.AKIntermediateError
	AttestationEvidenceRefusedError         = appraisal.EvidenceRefusedError
	AttestationRemoteEvidenceRefusedError   = appraisal.RemoteEvidenceRefusedError
)

var (
	ErrAttestationAppraisalNilRequest       = appraisal.ErrNilRequest
	ErrAttestationAppraisalInvalidName      = appraisal.ErrInvalidName
	ErrAttestationAppraisalInvalidConfig    = appraisal.ErrInvalidConfig
	ErrAttestationAppraisalInvalidTenant    = appraisal.ErrInvalidTenant
	ErrAttestationAppraisalStoreUnavailable = appraisal.ErrStoreUnavailable
	ErrAttestationRecordNotFound            = appraisal.ErrRecordNotFound
	ErrAttestationEndorsementInvalid        = appraisal.ErrEndorsementInvalid
	ErrAttestationReferenceValuesRejected   = appraisal.ErrReferenceValuesRejected
	ErrAttestationReferenceBankUncovered    = appraisal.ErrReferenceBankUncovered
	ErrAttestationHostNotVerified           = appraisal.ErrHostNotVerified
	ErrAttestationPCRMismatch               = appraisal.ErrPCRMismatch
	ErrAttestationQuoteNotBound             = appraisal.ErrQuoteNotBound
	ErrAttestationQuotedPCRDigestMismatch   = appraisal.ErrQuotedPCRDigestMismatch
	ErrAttestationPCRBankUnavailable        = appraisal.ErrPCRBankUnavailable
	ErrAttestationInvalidRepository         = appraisal.ErrInvalidRepository
	ErrAttestationInvalidSigningKey         = appraisal.ErrInvalidSigningKey
	ErrAttestationSigningKeyRefused         = appraisal.ErrSigningKeyRefused
	ErrAttestationInvalidAKIntermediate     = appraisal.ErrInvalidAKIntermediate
	ErrAttestationEvidenceRefused           = appraisal.ErrEvidenceRefused
)

// AttestationEvidenceRefusedCode is the reason code a server sends with an
// evidence refusal, from which a remote client restores
// ErrAttestationEvidenceRefused.
const AttestationEvidenceRefusedCode = appraisal.EvidenceRefusedCode

// AttestationAppraisalCheckLaunchLog names the launch-log appraisal check.
const AttestationAppraisalCheckLaunchLog = appraisal.AppraisalCheckLaunchLog

// AttestationAppraisalCheckIMALog names the IMA list appraisal check.
const AttestationAppraisalCheckIMALog = appraisal.AppraisalCheckIMALog

// ErrAttestationIMALogIgnored is returned to a client that sent an IMA list
// when the server's response carries no ima-log check: the server did not
// appraise the list, so its verdict is not accepted.
var ErrAttestationIMALogIgnored = appraisal.ErrIMALogIgnored

// ErrAttestationIMALogVerdictContradicted is returned to a client that sent
// an IMA list when the server's response is verified but its ima-log check
// did not pass: the verdict affirms an os layer the server could not judge,
// or judged forged, so it is not accepted.
var ErrAttestationIMALogVerdictContradicted = appraisal.ErrIMALogVerdictContradicted

// CheckAttestationIMALogAcknowledged returns ErrAttestationIMALogIgnored
// when a request carried an IMA list and the response has no ima-log check.
var CheckAttestationIMALogAcknowledged = appraisal.CheckIMALogAcknowledged

// AttestationIMAMeasurements is what the appraisal learned from the
// kernel's IMA list: its class, the boot_aggregate status and the files
// it judged.
type AttestationIMAMeasurements = appraisal.IMAMeasurements

// Container launch: the trust level a launch runs under, its launch policy
// and the launch-approval refusal. AttestationContainerTrustLevel is the
// container launch tier, distinct from AttestationTrustLevel (key trust).
type (
	AttestationContainerTrustLevel    = appraisal.TrustLevel
	AttestationLaunchPolicy           = appraisal.LaunchPolicy
	AttestationLaunchNotApprovedError = appraisal.LaunchNotApprovedError
)

// Container launch trust levels.
const (
	AttestationContainerTrustLevelDefault  = appraisal.TrustLevelDefault
	AttestationContainerTrustLevelNone     = appraisal.TrustLevelNone
	AttestationContainerTrustLevelPinned   = appraisal.TrustLevelPinned
	AttestationContainerTrustLevelMeasured = appraisal.TrustLevelMeasured
	AttestationContainerTrustLevelAttested = appraisal.TrustLevelAttested
)

// The measurement log of measured container launches.
type (
	AttestationMeasurementLog      = appraisal.MeasurementLog
	AttestationMeasurementLogEntry = appraisal.MeasurementLogEntry
	AttestationMeasurementLogError = appraisal.MeasurementLogError
)

// Measurement log entry kinds.
const (
	AttestationMeasurementLogLaunch = appraisal.MeasurementLogLaunch
	AttestationMeasurementLogAnchor = appraisal.MeasurementLogAnchor
)

// Measurement log constructors and checks.
var (
	NewAttestationMeasurementLog       = appraisal.NewMeasurementLog
	ReplayAttestationMeasurementLog    = appraisal.ReplayMeasurementLog
	VerifyAttestationMeasurementLog    = appraisal.VerifyMeasurementLog
	AttestationLaunchMeasurementRecord = appraisal.LaunchMeasurementRecord
)

// The launch log's evidence format: its name and the format registry entry
// a host registers so an appraiser given its own registry
// (WithAttestationFormats) still appraises the launch log.
const AttestationLaunchLogFormat = appraisal.LaunchLogFormat

var AttestationLaunchLogEntry = appraisal.LaunchLogEntry

// Attestation results recording.
type (
	AttestationResults           = appraisal.Results
	AttestationResultRecord      = appraisal.ResultRecord
	AttestationQuoteClock        = appraisal.QuoteClock
	AttestationResultStore       = appraisal.ResultStore
	AttestationAtomicResultStore = appraisal.AtomicResultStore
	AttestationDAOResultStore    = appraisal.DAOResultStore
	AttestationLaunchEntry       = appraisal.LaunchEntry
	AttestationPolicyException   = appraisal.PolicyException
)

// The result format this code writes, the platform class of a TPM quote
// appraisal, the policy exception of an allow-unsigned launch and the
// launch coverage of a result.
const (
	AttestationResultFormatVersion          = appraisal.ResultFormatVersion
	AttestationPlatformClassTPM             = appraisal.PlatformClassTPM
	AttestationPolicyExceptionAllowUnsigned = appraisal.PolicyExceptionAllowUnsigned
	AttestationLaunchCoverageUnproven       = appraisal.LaunchCoverageUnproven
	AttestationLaunchCoverageSinceReset     = appraisal.LaunchCoverageSinceReset
	AttestationLaunchCoverageSinceBoot      = appraisal.LaunchCoverageSinceBoot
)

// Attestation results constructors and the appraiser option recording them.
var (
	NewAttestationResults  = appraisal.NewResults
	WithAttestationResults = appraisal.WithResults
	AttestationSubject     = appraisal.AttestationSubject

	NewAttestationDAOResultStore = appraisal.NewDAOResultStore

	// AttestationLayerResultID is the result identifier of one layer's
	// stored result under an appraisal identifier.
	AttestationLayerResultID = appraisal.LayerResultID
)

// Measurement log and results sentinel errors.
var (
	ErrAttestationResultsConfig               = appraisal.ErrResultsConfig
	ErrAttestationResultContended             = appraisal.ErrResultContended
	ErrAttestationMeasurementRegisterNotReset = appraisal.ErrMeasurementRegisterNotReset
	ErrAttestationResultExists                = appraisal.ErrResultExists
	ErrAttestationResultKeepNotAtomic         = appraisal.ErrResultKeepNotAtomic
	ErrAttestationUnsupportedResultFormat     = appraisal.ErrUnsupportedResultFormat
)
