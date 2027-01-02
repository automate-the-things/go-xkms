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
	"bytes"
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/x509"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"fmt"
	"maps"
	"math"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/internal/akchain"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/internal/withdrawals"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/refvalue"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/internal/rootsnapshot"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// This file is the attestation Verifier of RFC 9334 (handbook doc 00 §R:
// "appraisal, the reference-value and endorsement store, attestation
// results"). go-xkms owns the evidence-level primitives — quote, AK
// certificate, event log and signed-CoRIM checks — and this layer composes
// them into an appraisal against stored, signed reference values.
//
// Reference values are accepted ONLY as a signed CoRIM that verifies against
// an endorsement the tenant stored beforehand. There is no trust on first use:
// a device's own report never becomes its baseline. The signature is checked
// again at every appraisal, so deleting a signer's endorsement withdraws every
// baseline it signed.

// EndorsementKind names what an endorsement anchors.
type EndorsementKind string

const (
	// EndorsementReferenceSigner anchors reference values: a CA certificate
	// under which signed CoRIM signers chain (via the COSE x5chain header),
	// or a pinned public key the COSE signature must verify under.
	EndorsementReferenceSigner EndorsementKind = "reference-signer"

	// EndorsementAKRoot anchors attestation-key certificates: a CA
	// certificate the AK certificate must chain to.
	EndorsementAKRoot EndorsementKind = "ak-root"

	// EndorsementAndroidRoot anchors Android key attestation chains: a CA
	// certificate, such as a Google hardware attestation root, the chain
	// must end in.
	EndorsementAndroidRoot EndorsementKind = "android-root"

	// EndorsementEKRoot anchors TPM endorsement key certificates: a TPM
	// manufacturer's CA certificate the EK certificate must chain to.
	EndorsementEKRoot EndorsementKind = "ek-root"
)

// The endorsement kinds are reference-signer, which is no evidence format
// and stays fixed, and the root purposes the registered evidence formats
// declare (format.Entry.RootPurposes). A root purpose anchors a certificate
// chain, so a pinned public key cannot stand in for it.

// shippedRootKinds are the root purposes of the formats the server ships
// (tpm, the launch log and Android key attestation). An Appraiser given no
// format registry (WithFormats) accepts these.
var shippedRootKinds = []EndorsementKind{EndorsementAKRoot, EndorsementAndroidRoot, EndorsementEKRoot}

// Appraisal check names.
const (
	AppraisalCheckAKCertificate = "ak-certificate"
	AppraisalCheckQuote         = "quote"
	AppraisalCheckEventLog      = "event-log"
	AppraisalCheckBaseline      = "baseline"
	AppraisalCheckAndroidKey    = "android-key-attestation"
	AppraisalCheckEKCertificate = "ek-certificate"
	AppraisalCheckLaunchLog     = "launch-log"
	AppraisalCheckIMALog        = "ima-log"
)

// AppraisalOutcome is one check's result.
type AppraisalOutcome string

const (
	// AppraisalPass reports evidence that was present and verified.
	AppraisalPass AppraisalOutcome = "pass"

	// AppraisalForged reports evidence that was present and is wrong: the
	// grounds for treating the attester as compromised.
	AppraisalForged AppraisalOutcome = "forged"

	// AppraisalAbsent reports a check that could not run: evidence or a
	// trust anchor or a reference is missing. Nothing was proven wrong.
	AppraisalAbsent AppraisalOutcome = "absent"

	// AppraisalSkipped reports optional evidence the attester did not send.
	AppraisalSkipped AppraisalOutcome = "skipped"
)

// BaselineSourceSigned is the only baseline source the Verifier has: signed
// reference values.
const BaselineSourceSigned = "signed"

// Endorsement is a stored trust anchor.
type Endorsement struct {
	Name           string          `json:"name"`
	Kind           EndorsementKind `json:"kind"`
	CertificatePEM []byte          `json:"certificate_pem,omitempty"`
	PublicKeyPEM   []byte          `json:"public_key_pem,omitempty"`
	CreatedAt      time.Time       `json:"created_at"`
}

// PutEndorsementRequest stores (or replaces) an endorsement. Exactly one of
// CertificatePEM and PublicKeyPEM is set; an ak-root needs a certificate.
type PutEndorsementRequest struct {
	Name           string          `json:"name"`
	Kind           EndorsementKind `json:"kind"`
	CertificatePEM []byte          `json:"certificate_pem,omitempty"`
	PublicKeyPEM   []byte          `json:"public_key_pem,omitempty"`
}

// ListEndorsementsRequest filters endorsements by kind; empty lists all.
type ListEndorsementsRequest struct {
	Kind EndorsementKind `json:"kind,omitempty"`
}

// ListEndorsementsResponse lists endorsements, ordered by name.
type ListEndorsementsResponse struct {
	Endorsements []*Endorsement `json:"endorsements"`
}

// DeleteEndorsementRequest removes an endorsement.
type DeleteEndorsementRequest struct {
	Name string `json:"name"`
}

// ReferenceValues describes a stored, verified signed CoRIM.
type ReferenceValues struct {
	Name       string `json:"name"`
	ManifestID string `json:"manifest_id"`
	Profile    string `json:"profile,omitempty"`
	Signer     string `json:"signer,omitempty"`
	// Repository, when set, is the repository the reference values belong
	// to: they verify under its signing key rather than the endorsements.
	Repository string    `json:"repository,omitempty"`
	NotBefore  time.Time `json:"not_before,omitzero"`
	NotAfter   time.Time `json:"not_after,omitzero"`
	// PCRIndices are the PCR indices the reference values cover, ascending.
	PCRIndices []uint32  `json:"pcr_indices"`
	StoredAt   time.Time `json:"stored_at"`
	// SignedCoRIM is the COSE_Sign1 signed CoRIM as stored.
	SignedCoRIM []byte `json:"signed_corim,omitempty"`
}

// PutReferenceValuesRequest stores (or replaces) reference values. The
// signed CoRIM must verify against a stored reference-signer endorsement.
type PutReferenceValuesRequest struct {
	Name        string `json:"name"`
	SignedCoRIM []byte `json:"signed_corim"`
	// Repository, when set, names the OCI repository the reference values
	// belong to. They then verify under the repository's signing key alone:
	// its bound key, or else the tenant's release key. Without it they
	// verify against the tenant's reference-signer endorsements.
	Repository string `json:"repository,omitempty"`
}

// GetReferenceValuesRequest names stored reference values.
type GetReferenceValuesRequest struct {
	Name string `json:"name"`
}

// ListReferenceValuesResponse lists stored reference values (without the
// signed CoRIM bodies), ordered by name.
type ListReferenceValuesResponse struct {
	ReferenceValues []*ReferenceValues `json:"reference_values"`
}

// DeleteReferenceValuesRequest removes stored reference values.
type DeleteReferenceValuesRequest struct {
	Name string `json:"name"`
}

// AppraiseQuoteRequest is TPM quote evidence plus the reference values to
// appraise it against.
type AppraiseQuoteRequest struct {
	// AKCertificatePEM is the attestation-key certificate, leaf first, with
	// any intermediates after it.
	AKCertificatePEM []byte `json:"ak_certificate_pem"`

	// EKCertificatePEM is the endorsement key certificate of the TPM the
	// attestation key is in, leaf first, with any intermediates after it.
	// Optional. The appraisal ties it to the attestation key certificate
	// and reads the result's root class from the two certificates only.
	EKCertificatePEM []byte `json:"ek_certificate_pem,omitempty"`

	// Quote is the marshaled TPMS_ATTEST.
	Quote []byte `json:"quote"`

	// Signature is the attestation key's signature over Quote.
	Signature []byte `json:"signature"`

	// Nonce is the verifier-issued qualifying data the quote must carry.
	Nonce []byte `json:"nonce"`

	// PCRs are the values the attester read for the quoted selection.
	PCRs map[uint32][]byte `json:"pcrs"`

	// EventLog is the TCG crypto-agile event log. Optional.
	EventLog []byte `json:"event_log,omitempty"`

	// ReferenceValues names the stored reference values to compare against.
	ReferenceValues string `json:"reference_values"`

	// PCRBank names the bank PCRs were quoted in ("sha256", ...). It is
	// read with LaunchLog.
	PCRBank string `json:"pcr_bank,omitempty"`

	// LaunchLog is the node measurement log of a measured launch. When it
	// is non-nil it must replay to each of the Appraiser's launch registers
	// (WithLaunchRegisters): the boot event log leaves those out and the
	// reference values judge the launches it records on them, exactly as
	// AppraiseHost judges a measured launch. Without configured registers it
	// must replay to the quoted registers it names, judged as any other.
	// Optional. A present but empty log is evidence too, so JSON keeps it:
	// an absent log is null and an empty one is [], never both dropped.
	LaunchLog []MeasurementLogEntry `json:"launch_log,omitzero"`

	// IMALog is the kernel's binary IMA measurement list
	// (binary_runtime_measurements), templates ima-ng, ima-sig, ima-modsig
	// and ima-buf. When it is present the list is proven against quoted register 10 and its
	// files compared with the signed reference values' file entries: the
	// check ima-log and the os layer's claims. Optional. A present list is
	// always parsed, an empty one included (it is malformed evidence), so
	// JSON keeps the difference: an absent list is omitted and an empty one
	// is "", never dropped.
	IMALog []byte `json:"ima_log,omitzero"`

	// platformTPM requires the attestation key of a platform's own TPM: the
	// key of a virtual TPM is then not accepted. AppraiseHost sets it.
	platformTPM bool
}

// launchEvidence returns the host evidence of a request carrying a launch
// log, its launch registers the quoted registers the log has an entry on,
// which steer its replay alone (launchPCRsFromLog); nil without a launch log.
func (req *AppraiseQuoteRequest) launchEvidence() *HostEvidence {
	if req == nil || req.LaunchLog == nil {
		return nil
	}
	ev := &HostEvidence{
		ReferenceValues: req.ReferenceValues,
		Nonce:           req.Nonce,
		Quoted:          req.Quote,
		Signature:       req.Signature,
		PCRs:            req.PCRs,
		EventLog:        req.EventLog,
		PCRBank:         req.PCRBank,
		LaunchLog:       req.LaunchLog,
		// The submitter chose which registers its log records.
		launchPCRsFromLog:  true,
		launchLogSubmitted: true,
	}
	// An out-of-bounds PCR set is refused by appraiseQuote; it derives no
	// launch registers, so its size never drives the work done here.
	if invalidPCRSet(req.PCRs) != "" {
		return ev
	}
	launch := make(map[uint32]struct{}, len(req.PCRs))
	for i := range req.LaunchLog {
		e := &req.LaunchLog[i]
		if e.PCR < 0 || uint64(e.PCR) > math.MaxUint32 {
			continue
		}
		index := uint32(e.PCR)
		if _, quoted := req.PCRs[index]; !quoted {
			continue
		}
		if _, seen := launch[index]; !seen {
			launch[index] = struct{}{}
			ev.LaunchPCRs = append(ev.LaunchPCRs, index)
		}
	}
	slices.Sort(ev.LaunchPCRs)
	return ev
}

// AppraisalCheck is one check of an appraisal.
type AppraisalCheck struct {
	Name    string           `json:"name"`
	Outcome AppraisalOutcome `json:"outcome"`
	Reason  string           `json:"reason,omitempty"`
}

// AttestationResult is the Verifier's attestation result for one appraisal.
type AttestationResult struct {
	// ID identifies the result: every appraisal has its own, and the
	// Appraiser keeps the result under it when it has a results store
	// (Results.Get). An audit record or a key release names it.
	ID string `json:"id,omitempty"`

	// FormatVersion is the version of this result's stored form,
	// ResultFormatVersion when it was written, so a kept result is read by
	// later code.
	FormatVersion int `json:"format_version,omitempty"`

	// PlatformClass is the platform class of the evidence appraised, as
	// the Verifier judged it (PlatformClassTPM for a TPM quote); a caller
	// never states its own class.
	PlatformClass string `json:"platform_class,omitempty"`

	// RootClass is what the attestation key is rooted in, read from the
	// certificates only (Appraiser.AppraiseQuote): virtual for an EK or AK
	// certificate with the virtual TPM policy, hardware-rooted for an EK
	// that chains to a TPM manufacturer's ek-root, platform-rooted for one
	// under the endorsement intermediate. Empty when no EK certificate is
	// tied to a verified attestation key: such a result releases nothing
	// that needs a class.
	RootClass claims.RootClass `json:"root_class,omitempty"`

	// Verified is true only when every check that ran passed and none was
	// absent.
	Verified bool `json:"verified"`

	// CryptographicFailure is true when a check found evidence that was
	// present and wrong — the grounds for quarantine, as opposed to missing
	// evidence, which is grounds only for denying service.
	CryptographicFailure bool `json:"cryptographic_failure"`

	// Checks report each check's outcome, in evaluation order.
	Checks []AppraisalCheck `json:"checks"`

	// ReferenceValues, ManifestID and Signer identify the baseline used.
	ReferenceValues string `json:"reference_values,omitempty"`
	ManifestID      string `json:"manifest_id,omitempty"`
	Signer          string `json:"signer,omitempty"`

	// BaselineSource is always BaselineSourceSigned when a baseline was
	// evaluated.
	BaselineSource string `json:"baseline_source,omitempty"`

	// TrustAnchor names the stored endorsement a device chain anchored in
	// (Android key attestation and EK certificate appraisals).
	TrustAnchor string `json:"trust_anchor,omitempty"`

	// TrustRootLists are the positions of the signed trust-root lists the
	// platform trust-root store held when the appraisal read it to judge
	// withdrawn roots (docs/SPEC.md trust-root-list-sync).
	TrustRootLists []truststore.RootListPosition `json:"trust_root_lists,omitempty"`

	// BootState is the verified boot state an Android key attestation
	// claims in its hardware-enforced root of trust.
	BootState string `json:"boot_state,omitempty"`

	// KeyOrigin is where an Android attested key was created; always
	// KeyOriginGenerated for a key that affirms.
	KeyOrigin string `json:"key_origin,omitempty"`

	// FirmwareStages and BootStages are the stages a stage table names, one
	// claim per stage, in the layer the table puts it in (see StageList).
	// They are made only when the quote, the replay, the stage table's
	// events and the final values pass; stages that do not affirm leave the
	// baseline absent, with their claims kept to name them.
	FirmwareStages StageList `json:"firmware_stages,omitempty"`
	BootStages     StageList `json:"boot_stages,omitempty"`

	// UEFIFirmware and UEFIBoot are the claims a PC or UEFI platform's log
	// makes without a stage table: the first measurement, firmware, option
	// ROMs and Secure Boot state in the firmware layer; the unified kernel
	// image, kernel, command line and initrd in the boot layer. They are
	// made only when the quote and the replay pass and the baseline is not
	// forged. An event the log does not place is StageUnclassified; it
	// keeps its layer's signed result from affirming and leaves the
	// baseline's outcome as it is.
	UEFIFirmware StageList `json:"uefi_firmware,omitempty"`
	UEFIBoot     StageList `json:"uefi_boot,omitempty"`

	// AppraisedAt is when the appraisal ran.
	AppraisedAt time.Time `json:"appraised_at"`

	// IMAMeasurements is the os layer's claim ima_measurements: what the
	// appraisal of the request's IMA list found. Nil when the request
	// carries no list.
	IMAMeasurements *IMAMeasurements `json:"ima_measurements,omitempty"`

	// IMAPolicyExceptions is the os layer's claim ima_policy_exceptions:
	// the folders the signed reference values name in which files they do
	// not list are allowed. Set only when a list was compared with them.
	IMAPolicyExceptions []string `json:"ima_policy_exceptions,omitempty"`

	// Results are the signed per-layer attestation results the Verifier
	// issued for this appraisal (one compact JWS per layer), when the
	// Appraiser has a ResultIssuer.
	Results []string `json:"results,omitempty"`

	// LaunchEntries are the launches of the measurement log a verified
	// quote proves: set only when the launch log replays to every quoted
	// launch register (the launch-log check passed), and only for entries
	// of those registers in the quoted bank. A log that does not replay
	// yields none.
	LaunchEntries []LaunchEntry `json:"launch_entries,omitempty"`

	// PolicyExceptions are the launches among LaunchEntries the launch
	// policy admitted only by an exception (an allow-unsigned grant). Like
	// LaunchEntries they come only from a log that replays. An empty list
	// proves no exception since boot only when LaunchCoverage is
	// LaunchCoverageSinceBoot: an empty list alone is not a clean history.
	PolicyExceptions []PolicyException `json:"policy_exceptions,omitempty"`

	// LaunchCoverage says how much launch history a submitted launch log
	// proves: empty without a log, else LaunchCoverageUnproven,
	// LaunchCoverageSinceReset or LaunchCoverageSinceBoot.
	LaunchCoverage string `json:"launch_coverage,omitempty"`
}

const (
	// LaunchCoverageUnproven is a launch log that proves no launch history:
	// its format is not registered (WithFormats), no launch register is
	// configured, the quote is not verified, the log does not replay, it
	// names a register outside the verified replay (one that is not
	// replayed, or in another bank), if only by an anchor, or its first
	// entry on a launch register is not an anchor at the reset value.
	// LaunchEntries and PolicyExceptions, when set, are launches the replay
	// proves; others may be missing.
	LaunchCoverageUnproven = "unproven"
	// LaunchCoverageSinceReset is a log whose every launch is proven, on
	// registers of which one can be reset during a boot (PCRs 16 to 23): the
	// launches and exceptions are those since the register's last reset,
	// and earlier ones may be missing.
	LaunchCoverageSinceReset = "since-reset"
	// LaunchCoverageSinceBoot is a log whose every launch is proven, on
	// registers only a platform reset clears, each replayed from an anchor
	// at its reset value: the launches and exceptions are every one since
	// boot.
	LaunchCoverageSinceBoot = "since-boot"
)

// lastBootLaunchPCR is the last register only a platform reset clears:
// above it a process can reset PCRs 16 and 23, and a dynamic launch (DRTM)
// PCRs 17 to 22, so a replay proves history only since the last reset.
const lastBootLaunchPCR = 15

// resettableLaunchRegister reports whether one of registers can be reset
// during a boot.
func resettableLaunchRegister(registers []uint32) bool {
	return slices.ContainsFunc(registers, func(index uint32) bool { return index > lastBootLaunchPCR })
}

// ResultFormatVersion is the AttestationResult format this code writes.
const ResultFormatVersion = 1

// PlatformClassTPM is the platform class of a TPM quote appraisal.
const PlatformClassTPM = "tpm"

// PolicyExceptionAllowUnsigned is the policy exception of a launch an
// allow-unsigned grant admitted.
const PolicyExceptionAllowUnsigned = "allow-unsigned"

// LaunchEntry is one measured launch a replayed measurement log records.
// It carries only what the launch register measures: the image reference
// the launch asked for and the entry's place in the log are not measured,
// so a result never states them as proven.
type LaunchEntry struct {
	// ImageDigest is the content digest that was launched.
	ImageDigest string `json:"image_digest"`
	// ConfigDigest is the digest of the launch configuration.
	ConfigDigest string `json:"config_digest"`
	// PolicyDigest is the digest of the launch policy the launch ran under.
	PolicyDigest string `json:"policy_digest"`
	// TrustLabel is the operator-assigned workload identity.
	TrustLabel string `json:"trust_label,omitempty"`
	// AllowUnsigned names the allow-unsigned grant that admitted an
	// unsigned image; empty for a signed launch.
	AllowUnsigned string `json:"allow_unsigned,omitempty"`
	// PCR and Bank name the register the launch was extended into.
	PCR  int    `json:"pcr"`
	Bank string `json:"bank"`
}

// PolicyException is a launch the launch policy admitted only by an
// exception.
type PolicyException struct {
	// Kind is the exception: PolicyExceptionAllowUnsigned.
	Kind string `json:"kind"`
	// Grant names the grant that made the exception.
	Grant string `json:"grant"`
	// ImageDigest is the content digest that was launched.
	ImageDigest string `json:"image_digest"`
}

// provenLaunches returns the launch entries and policy exceptions of ev's
// launch log on its launch registers in the quoted bank. Call it only once
// the log replayed to every one of those registers.
func provenLaunches(ev *HostEvidence) ([]LaunchEntry, []PolicyException) {
	var entries []LaunchEntry
	var exceptions []PolicyException
	for i := range ev.LaunchLog {
		e := &ev.LaunchLog[i]
		if e.Kind != MeasurementLogLaunch || e.Bank != ev.PCRBank ||
			!slices.ContainsFunc(ev.LaunchPCRs, func(index uint32) bool { return int(index) == e.PCR }) {
			continue
		}
		entries = append(entries, LaunchEntry{
			ImageDigest: e.ImageDigest, ConfigDigest: e.ConfigDigest,
			PolicyDigest: e.PolicyDigest, TrustLabel: e.TrustLabel, AllowUnsigned: e.AllowUnsigned,
			PCR: e.PCR, Bank: e.Bank,
		})
		if e.AllowUnsigned != "" {
			exceptions = append(exceptions, PolicyException{
				Kind: PolicyExceptionAllowUnsigned, Grant: e.AllowUnsigned, ImageDigest: e.ImageDigest,
			})
		}
	}
	return entries, exceptions
}

// newResultID returns a fresh result identifier: 128 random bits in hex.
func newResultID() (string, error) {
	var id [16]byte
	if _, err := rand.Read(id[:]); err != nil {
		return "", fmt.Errorf("attestation result: identifier: %w", err)
	}
	return hex.EncodeToString(id[:]), nil
}

// ResultIssuer signs the per-layer attestation results of an appraisal
// (pkg/attestation/results.Issuer).
type ResultIssuer interface {
	IssueResults(tenant string, result *AttestationResult) ([]string, error)
}

// =============================================================================
// Appraiser
// =============================================================================

// Appraiser is the RFC 9334 Verifier's appraisal library: it keeps a tenant's
// endorsements and signed reference values in a Store and appraises TPM
// evidence against them. Every method is scoped to the tenant it is given;
// the service layer passes the authenticated caller's.
type Appraiser struct {
	store       *Store
	now         func() time.Time
	signingKeys SigningKeySource
	// platformRoots is the platform trust-root store; an ak-root it holds
	// in quarantine or has removed anchors no attestation key. Nil
	// consults no store.
	platformRoots truststore.PlatformRootLister
	// results records the result of every quote that verified as its
	// attestation key's latest. Nil records nothing.
	results *Results
	// issuer signs the per-layer results of each appraisal; nil issues
	// none.
	issuer ResultIssuer
	// launchRegisters are the registers a container runtime extends at
	// launch; a quote appraisal with a launch log replays every one of
	// them, whatever registers the submitted log records. Empty proves no
	// launch from a submitted log.
	launchRegisters []uint32
	// endorsementIntermediate is the issuer of platform and virtual TPM EK
	// certificates; nil classes no EK as platform-rooted.
	endorsementIntermediate *x509.Certificate
	// tenantEndorsementIntermediates resolves the TPM endorsement
	// intermediates of a tenant's own CA hierarchy; an EK issued under one
	// is platform-rooted. Nil resolves none.
	tenantEndorsementIntermediates TenantEndorsementIntermediates
	// formats is the format registry whose root purposes are the
	// endorsement kinds; nil accepts the shipped formats' (shippedRootKinds).
	formats *format.Registry
	// formatsSet records that WithFormats was given, so a nil registry is
	// refused rather than read as the shipped formats.
	formatsSet bool
}

// TenantEndorsementIntermediates returns the active and the revoked TPM
// endorsement intermediates a tenant's own CA hierarchy issues EK
// certificates under (ACME endorse-01 through a tenant tpm-endorsement CA):
// an EK under either is the platform's, never a TPM manufacturer's.
type TenantEndorsementIntermediates func(ctx context.Context, tenant string) (active, revoked []*x509.Certificate, err error)

// WithTenantEndorsementIntermediates sets the source of each tenant's own
// TPM endorsement intermediates. A quote whose tied EK certificate chains to
// an active one is platform-rooted, and to a revoked one has no class, even when the tenant also endorses that
// issuer, or a CA above it, as an ek-root: a platform-issued EK never
// satisfies a hardware-only policy. A source error fails the appraisal.
func WithTenantEndorsementIntermediates(source TenantEndorsementIntermediates) Option {
	return func(a *Appraiser) {
		a.tenantEndorsementIntermediates = source
	}
}

// WithLaunchRegisters names the registers a container runtime extends at
// launch. AppraiseQuote replays a submitted launch log to each of them: one
// the log records nothing for, or the quote does not cover, leaves the
// appraisal absent, so an omitted register never yields launches stated as
// proven. A register only the submitted log names is not a launch register:
// the log never adds to this set, and a launch it records on another quoted
// register leaves every launch unproven. Without this option a submitted log
// is still replayed to the quoted registers it names, which every other check
// judges as ordinary registers, but proves no launches (AttestationResult.LaunchEntries and PolicyExceptions stay unset).
func WithLaunchRegisters(indices ...uint32) Option {
	return func(a *Appraiser) {
		registers := slices.Clone(indices)
		slices.Sort(registers)
		a.launchRegisters = slices.Compact(registers)
	}
}

// WithResultIssuer makes the Appraiser issue signed per-layer attestation
// results after each quote appraisal.
func WithResultIssuer(issuer ResultIssuer) Option {
	return func(a *Appraiser) {
		a.issuer = issuer
	}
}

// Option configures an Appraiser.
type Option func(*Appraiser)

// WithPlatformRoots makes the platform trust-root store authoritative over
// the tenant's ak-root endorsements: an endorsed root the store holds in
// quarantine (the synced purpose) or has removed (a tombstone that keeps its
// fingerprint) anchors no attestation key, and a store error fails the
// appraisal.
//
// A *truststore.DAOStore, or a store with a method
//
//	PlatformRootSnapshot(ctx context.Context) (quarantined, removed []string, positions []truststore.RootListPosition, err error)
//
// is read as one snapshot, and the result names the signed trust-root
// lists it was judged by. A truststore.RootListPositioner (an adapter
// embedding a DAOStore) is read with its positions on both sides of its
// withdrawals; an unreadable or unsettled position fails the appraisal.
// Any other PlatformRootLister is read apart (see listedWithdrawals) and
// names no list. A store whose roots move, or that holds lists, adds it.
func WithPlatformRoots(roots truststore.PlatformRootLister) Option {
	return func(a *Appraiser) {
		a.platformRoots = roots
	}
}

// WithEndorsementIntermediate sets the endorsement intermediate, the CA
// that issues the EK certificates of platform (firmware) and virtual TPMs.
// A quote whose tied EK certificate chains to it, without the virtual TPM
// policy, is platform-rooted. Without it, or while the platform trust-root
// store (WithPlatformRoots) holds it in quarantine or has removed it, no EK
// is platform-rooted.
func WithEndorsementIntermediate(cert *x509.Certificate) Option {
	return func(a *Appraiser) {
		a.endorsementIntermediate = cert
	}
}

// WithClock sets the clock that appraisal times and certificate and CoRIM
// validity are judged against. The default is time.Now; nil keeps it.
func WithClock(now func() time.Time) Option {
	return func(a *Appraiser) {
		if now != nil {
			a.now = now
		}
	}
}

// WithResults keeps every result in results by its identifier, and records
// the result of an appraised quote that verified as the latest of its
// attestation key. A result that cannot be kept or recorded fails the
// appraisal. The store of results must be an AtomicResultStore.
func WithResults(results *Results) Option {
	return func(a *Appraiser) {
		a.results = results
	}
}

// WithFormats sets the format registry whose entries' root purposes are the
// endorsement kinds, beside reference-signer, the Appraiser stores and
// anchors evidence in, and which decides whether a launch log is judged
// (LaunchLogFormat). Without it the shipped formats are; a nil registry is
// refused by NewAppraiser.
func WithFormats(formats *format.Registry) Option {
	return func(a *Appraiser) {
		a.formats = formats
		a.formatsSet = true
	}
}

// NewAppraiser returns an Appraiser over store. A results store without
// conditional writes (WithResults) is a *ConfigError wrapping
// ErrResultKeepNotAtomic. A nil format registry (WithFormats) is a
// *ConfigError.
func NewAppraiser(store *Store, opts ...Option) (*Appraiser, error) {
	if store == nil {
		return nil, &ConfigError{Field: "store", Reason: "is required"}
	}
	a := &Appraiser{store: store, now: time.Now}
	for _, opt := range opts {
		opt(a)
	}
	if a.formatsSet && a.formats == nil {
		return nil, &ConfigError{Field: "formats", Reason: "is nil"}
	}
	// Every appraisal keeps its result, so a store that cannot is refused
	// here and not by each appraisal.
	if a.results != nil && !a.results.keeps() {
		return nil, &ConfigError{Field: "results", Reason: "store cannot keep a result", Cause: ErrResultKeepNotAtomic}
	}
	return a, nil
}

// PutEndorsement stores (or replaces) one of the tenant's endorsements.
func (a *Appraiser) PutEndorsement(ctx context.Context, tenant string, req *PutEndorsementRequest) (*Endorsement, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if err := ValidateName(req.Name); err != nil {
		return nil, err
	}
	certPEM, keyPEM, err := canonicalEndorsement(req, a.rootKinds())
	if err != nil {
		return nil, err
	}
	endorsement := &Endorsement{
		Name:           req.Name,
		Kind:           req.Kind,
		CertificatePEM: certPEM,
		PublicKeyPEM:   keyPEM,
		CreatedAt:      a.now().UTC(),
	}
	if err := a.store.PutEndorsement(ctx, tenant, endorsement); err != nil {
		return nil, err
	}
	return endorsement, nil
}

// rootKinds returns the endorsement kinds the registered formats declare as
// their root purposes, sorted; the shipped ones without a format registry.
func (a *Appraiser) rootKinds() []EndorsementKind {
	if a.formats == nil {
		return shippedRootKinds
	}
	purposes := a.formats.RootPurposes()
	kinds := make([]EndorsementKind, 0, len(purposes))
	for _, p := range purposes {
		kinds = append(kinds, EndorsementKind(p))
	}
	return kinds
}

// anchorsKind reports whether a registered format of TPM evidence chains it to
// endorsements of kind. A stored endorsement outlives the registry it was
// uploaded under, so the kind is asked for again when evidence is judged.
//
// The entry is chosen by its class and its verifier. A quote request names no
// format, and format.Entry makes the class the statement of which platform's
// evidence a format carries, whatever its name. An entry of another class that
// declares the same root purpose says nothing about TPM quotes, and one without
// a verifier, such as LaunchLogEntry, is a log and carries no quote, so the
// purposes of neither count (format.Registry.RootPurposes). Of the shipped
// formats that leaves "tpm", which declares both kinds a quote is anchored in,
// ak-root and ek-root.
func (a *Appraiser) anchorsKind(kind EndorsementKind) bool {
	if a.formats == nil {
		return slices.Contains(shippedRootKinds, kind)
	}
	return slices.Contains(a.formats.RootPurposes(PlatformClassTPM), string(kind))
}

// refusedLaunchLog returns the check that answers a submitted launch log the
// Appraiser may not judge. A launch log is judged only while LaunchLogFormat
// is registered; it returns nil then, and without a format registry.
func (a *Appraiser) refusedLaunchLog() []AppraisalCheck {
	if a.formats == nil {
		return nil
	}
	if _, err := a.formats.Lookup(LaunchLogFormat); err != nil {
		return []AppraisalCheck{absentCheck(AppraisalCheckLaunchLog, "not evaluated: "+err.Error())}
	}
	return nil
}

// registeredLaunchLog returns host as the Appraiser may judge it. While the
// launch log format is refused, the returned evidence has no log and names no
// launch register, so it proves no launch and excludes none, and the check
// says why.
func (a *Appraiser) registeredLaunchLog(host *HostEvidence) (*HostEvidence, []AppraisalCheck) {
	if host.LaunchLog == nil {
		return host, nil
	}
	refused := a.refusedLaunchLog()
	if refused == nil {
		return host, nil
	}
	judged := *host
	judged.LaunchLog, judged.LaunchPCRs = nil, nil
	return &judged, refused
}

// submittedLaunchLog is registeredLaunchLog for the launch log of a quote
// request; nil evidence without one. The registry is asked before the launch
// registers are read off the log: a log whose format is refused is not
// walked, and only the fact that one was submitted is kept.
func (a *Appraiser) submittedLaunchLog(req *AppraiseQuoteRequest) (*HostEvidence, []AppraisalCheck) {
	if req == nil || req.LaunchLog == nil {
		return nil, nil
	}
	if refused := a.refusedLaunchLog(); refused != nil {
		return &HostEvidence{launchLogSubmitted: true}, refused
	}
	return a.withLaunchRegisters(req.launchEvidence()), nil
}

// kindsReason names the kinds an endorsement may have.
func kindsReason(rootKinds []EndorsementKind) string {
	names := []string{string(EndorsementReferenceSigner)}
	for _, k := range rootKinds {
		names = append(names, string(k))
	}
	return "kind must be one of " + strings.Join(names, ", ")
}

// canonicalEndorsement validates an endorsement upload and returns the PEM
// to persist: the validated certificate's or public key's DER, re-encoded,
// never the caller's bytes. Input with any PEM block beyond the one
// certificate or key is refused, so no other material is ever stored.
func canonicalEndorsement(req *PutEndorsementRequest, rootKinds []EndorsementKind) (certPEM, keyPEM []byte, err error) {
	rootKind := slices.Contains(rootKinds, req.Kind)
	if req.Kind != EndorsementReferenceSigner && !rootKind {
		return nil, nil, &EndorsementInvalidError{Reason: kindsReason(rootKinds)}
	}
	hasCert, hasKey := len(req.CertificatePEM) > 0, len(req.PublicKeyPEM) > 0
	if hasCert == hasKey {
		return nil, nil, &EndorsementInvalidError{Reason: "exactly one of certificate_pem and public_key_pem is required"}
	}
	if rootKind && !hasCert {
		return nil, nil, &EndorsementInvalidError{Reason: "an " + string(req.Kind) + " endorsement is a CA certificate"}
	}
	if hasCert {
		der, err := singlePEMBlock(req.CertificatePEM)
		if err != nil {
			return nil, nil, &EndorsementInvalidError{Reason: "certificate: " + err.Error()}
		}
		cert, err := x509.ParseCertificate(der)
		if err != nil {
			return nil, nil, &EndorsementInvalidError{Reason: "certificate: " + err.Error()}
		}
		if !cert.IsCA {
			return nil, nil, &EndorsementInvalidError{Reason: "certificate is not a CA certificate"}
		}
		return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw}), nil, nil
	}
	der, err := singlePEMBlock(req.PublicKeyPEM)
	if err != nil {
		return nil, nil, &EndorsementInvalidError{Reason: "public key: " + err.Error()}
	}
	key, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, nil, &EndorsementInvalidError{Reason: "public key: " + err.Error()}
	}
	canonical, err := x509.MarshalPKIXPublicKey(key)
	if err != nil {
		return nil, nil, &EndorsementInvalidError{Reason: "public key: " + err.Error()}
	}
	return nil, pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: canonical}), nil
}

// maxQuotedPCRs is the number of registers in a TPM 2.0 PC Client PCR bank;
// a quote appraisal refuses any PCR set larger than it or naming an index
// outside it.
const maxQuotedPCRs = 24

// singlePEMBlock returns the DER of the one PEM block in data, or data
// itself when it is not PEM. Any further PEM block or other trailing data
// after the block is refused.
func singlePEMBlock(data []byte) ([]byte, error) {
	block, rest := pem.Decode(data)
	if block == nil {
		return data, nil
	}
	if len(bytes.TrimSpace(rest)) != 0 {
		return nil, errors.New("exactly one PEM block is allowed")
	}
	return block.Bytes, nil
}

// ListEndorsements lists the tenant's endorsements, ordered by name. A nil
// request or an empty kind lists every kind.
func (a *Appraiser) ListEndorsements(ctx context.Context, tenant string, req *ListEndorsementsRequest) (*ListEndorsementsResponse, error) {
	if req == nil {
		req = &ListEndorsementsRequest{}
	}
	endorsements, err := a.loadEndorsements(ctx, tenant, req.Kind)
	if err != nil {
		return nil, err
	}
	listed := make([]*Endorsement, 0, len(endorsements))
	for _, e := range endorsements {
		listed = append(listed, publicEndorsement(e))
	}
	return &ListEndorsementsResponse{Endorsements: listed}, nil
}

// publicEndorsement returns a copy of e carrying only re-encoded public
// material: the one certificate and the one public key appraisal reads. A
// record written before uploads were canonicalised may hold raw DER or other
// blocks (a private key or trailing certificates); only the effective object
// is listed.
func publicEndorsement(e *Endorsement) *Endorsement {
	out := *e
	out.CertificatePEM = effectiveCertificatePEM(e.CertificatePEM)
	out.PublicKeyPEM = effectivePublicKeyPEM(e.PublicKeyPEM)
	return &out
}

// effectiveCertificatePEM re-encodes the one certificate appraisal reads from
// data under the legacy PEM-or-DER rules (parseCertificatePEM), or returns nil
// when there is none.
func effectiveCertificatePEM(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	cert, err := parseCertificatePEM(data)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})
}

// effectivePublicKeyPEM re-encodes the one PKIX public key appraisal reads
// from data under the legacy PEM-or-DER rules (parsePublicKeyPEM), or returns
// nil when there is none.
func effectivePublicKeyPEM(data []byte) []byte {
	if len(data) == 0 {
		return nil
	}
	pub, err := parsePublicKeyPEM(data)
	if err != nil {
		return nil
	}
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
}

// loadEndorsements reads the tenant's endorsements, optionally of one kind.
func (a *Appraiser) loadEndorsements(ctx context.Context, tenant string, kind EndorsementKind) ([]*Endorsement, error) {
	all, err := a.store.ListEndorsements(ctx, tenant)
	if err != nil {
		return nil, err
	}
	if kind == "" {
		return all, nil
	}
	out := make([]*Endorsement, 0, len(all))
	for _, e := range all {
		if e.Kind == kind {
			out = append(out, e)
		}
	}
	return out, nil
}

// DeleteEndorsement removes one of the tenant's endorsements. A missing one
// is a *RecordNotFoundError.
func (a *Appraiser) DeleteEndorsement(ctx context.Context, tenant string, req *DeleteEndorsementRequest) error {
	if req == nil {
		return ErrNilRequest
	}
	return a.store.DeleteEndorsement(ctx, tenant, req.Name)
}

// PutReferenceValues verifies a signed CoRIM against the tenant's
// reference-signer endorsements and stores it. Reference values no stored
// endorsement verifies are a *ReferenceValuesRejectedError: they are never
// trusted on first use.
func (a *Appraiser) PutReferenceValues(ctx context.Context, tenant string, req *PutReferenceValuesRequest) (*ReferenceValues, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	if err := ValidateName(req.Name); err != nil {
		return nil, err
	}
	if len(req.SignedCoRIM) == 0 {
		return nil, &ReferenceValuesRejectedError{Reason: "signed_corim is required"}
	}
	if req.Repository != "" {
		if err := ValidateRepository(req.Repository); err != nil {
			return nil, err
		}
	}
	manifest, err := a.verifyReferenceValues(ctx, tenant, req.Repository, req.SignedCoRIM)
	if err != nil {
		return nil, err
	}
	record, err := referenceValuesRecord(req.Name, req.SignedCoRIM, manifest, a.now().UTC())
	if err != nil {
		return nil, err
	}
	record.Repository = req.Repository
	if err := a.store.PutReferenceValues(ctx, tenant, record); err != nil {
		return nil, err
	}
	return record, nil
}

// verifyCoRIM verifies a signed CoRIM against the tenant's reference-signer
// endorsements: CA certificates as the x5chain roots, then each pinned key.
func (a *Appraiser) verifyCoRIM(ctx context.Context, tenant string, signed []byte) (*refvalue.Manifest, error) {
	signers, err := a.loadEndorsements(ctx, tenant, EndorsementReferenceSigner)
	if err != nil {
		return nil, err
	}
	if len(signers) == 0 {
		return nil, &ReferenceValuesRejectedError{Reason: "no reference-signer endorsement is stored; reference values are never trusted on first use"}
	}
	now := a.now()
	var failures []error
	roots := x509.NewCertPool()
	haveRoots := false
	for _, signer := range signers {
		if len(signer.CertificatePEM) == 0 {
			continue
		}
		cert, err := parseCertificatePEM(signer.CertificatePEM)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		roots.AddCert(cert)
		haveRoots = true
	}
	if haveRoots {
		manifest, err := refvalue.VerifySigned(signed, refvalue.VerifyOptions{Roots: roots, Now: now})
		if err == nil {
			return manifest, nil
		}
		failures = append(failures, err)
	}
	for _, signer := range signers {
		if len(signer.PublicKeyPEM) == 0 {
			continue
		}
		key, err := parsePublicKeyPEM(signer.PublicKeyPEM)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		manifest, err := refvalue.VerifySigned(signed, refvalue.VerifyOptions{PublicKey: key, Now: now})
		if err == nil {
			return manifest, nil
		}
		failures = append(failures, err)
	}
	cause := errors.Join(failures...)
	reason := "no reference-signer endorsement verifies the signed CoRIM"
	if cause != nil {
		reason += ": " + cause.Error()
	}
	return nil, &ReferenceValuesRejectedError{Reason: reason, Cause: cause}
}

// referenceBanks are the PCR banks reference values may cover. SHA-1 is not
// one: a SHA-1 bank is never appraised.
var referenceBanks = pcrBankHashes()

// referenceValuesRecord builds the stored record of a verified CoRIM.
func referenceValuesRecord(name string, signed []byte, manifest *refvalue.Manifest, storedAt time.Time) (*ReferenceValues, error) {
	if carriesComponents(manifest) {
		if err := judgeableComponents(manifest); err != nil {
			return nil, &ReferenceValuesRejectedError{Reason: err.Error(), Cause: err}
		}
	}
	indices := map[uint32]bool{}
	for _, hash := range referenceBanks {
		digests, err := manifest.PCRDigests(hash)
		if err != nil {
			return nil, &ReferenceValuesRejectedError{Reason: err.Error(), Cause: err}
		}
		for idx := range digests {
			indices[uint32(idx)] = true // #nosec G115 -- PCRDigests bounds idx to 0..23
		}
	}
	if len(indices) == 0 {
		return nil, &ReferenceValuesRejectedError{Reason: "the CoRIM carries no PCR reference values"}
	}
	// The file and folder entries an IMA appraisal reads are judged here
	// too: an unusable one never replaces a working record.
	if _, err := manifest.Files(); err != nil {
		return nil, &ReferenceValuesRejectedError{Reason: err.Error(), Cause: err}
	}
	if _, err := manifest.Folders(); err != nil {
		return nil, &ReferenceValuesRejectedError{Reason: err.Error(), Cause: err}
	}
	pcrs := make([]uint32, 0, len(indices))
	for idx := range indices {
		pcrs = append(pcrs, idx)
	}
	sort.Slice(pcrs, func(i, j int) bool { return pcrs[i] < pcrs[j] })
	return &ReferenceValues{
		Name:        name,
		ManifestID:  manifest.ID,
		Profile:     manifest.Profile,
		Signer:      manifest.Signer,
		NotBefore:   manifest.NotBefore.UTC(),
		NotAfter:    manifest.NotAfter.UTC(),
		PCRIndices:  pcrs,
		StoredAt:    storedAt,
		SignedCoRIM: signed,
	}, nil
}

// carriesComponents reports whether the manifest holds any stage table
// entry: a reference value whose environment carries an index. An indexed
// os environment whose measurements are all path keys is a file policy,
// not a stage (#3376): the file checks judge it. A path key in any other
// indexed entry is a stage entry, which the stage table refuses.
func carriesComponents(manifest *refvalue.Manifest) bool {
	for _, rv := range manifest.ReferenceValues {
		if rv.Environment.Index == nil {
			continue
		}
		osLayer := rv.Environment.Layer != nil && *rv.Environment.Layer == refvalue.LayerOS
		for _, meas := range rv.Measurements {
			if !osLayer || meas.Key.Kind != refvalue.KeyKindPath {
				return true
			}
		}
	}
	return false
}

// GetReferenceValues returns the tenant's stored reference values, with the
// signed CoRIM. A missing record is a *RecordNotFoundError.
func (a *Appraiser) GetReferenceValues(ctx context.Context, tenant string, req *GetReferenceValuesRequest) (*ReferenceValues, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	return a.store.GetReferenceValues(ctx, tenant, req.Name)
}

// ListReferenceValues lists the tenant's stored reference values, ordered by
// name, without their signed CoRIM bodies.
func (a *Appraiser) ListReferenceValues(ctx context.Context, tenant string) (*ListReferenceValuesResponse, error) {
	records, err := a.store.ListReferenceValues(ctx, tenant)
	if err != nil {
		return nil, err
	}
	for _, record := range records {
		record.SignedCoRIM = nil
	}
	return &ListReferenceValuesResponse{ReferenceValues: records}, nil
}

// DeleteReferenceValues removes the tenant's stored reference values. A
// missing record is a *RecordNotFoundError.
func (a *Appraiser) DeleteReferenceValues(ctx context.Context, tenant string, req *DeleteReferenceValuesRequest) error {
	if req == nil {
		return ErrNilRequest
	}
	return a.store.DeleteReferenceValues(ctx, tenant, req.Name)
}

// AppraiseQuote appraises TPM quote evidence against the tenant's stored, signed
// reference values. It returns an error only when the request is unusable, no
// registered format is of the class PlatformClassTPM (a *format.Error wrapping
// format.ErrUnknownFormat), or the store or the result issuer fails. Evidence that
// fails appraisal is a successful call whose result says Verified=false.
func (a *Appraiser) AppraiseQuote(ctx context.Context, tenant string, req *AppraiseQuoteRequest) (*AttestationResult, error) {
	// The empty tenant is the system tenant: the evidence and both result
	// records use the one system scope.
	tenant = scope.TenantName(tenant)
	host, refusedLog := a.submittedLaunchLog(req)
	result, _, _, latest, err := a.appraiseQuote(ctx, tenant, req, host, refusedLog)
	if err != nil {
		return nil, err
	}
	if err := a.finish(ctx, tenant, result, latest); err != nil {
		return nil, err
	}
	return result, nil
}

// finish signs result when the Appraiser has a result issuer, keeps it by
// its identifier and records it as the latest of its attestation key, in
// that order. Every appraisal verb ends here: a result the Verifier cannot
// sign is neither handed out nor stored, and Latest never names a result
// Get cannot return.
func (a *Appraiser) finish(ctx context.Context, tenant string, result *AttestationResult, latest *latestRecord) error {
	if a.issuer != nil {
		var err error
		if result.Results, err = a.issuer.IssueResults(tenant, result); err != nil {
			return fmt.Errorf("attestation result: %w", err)
		}
	}
	if err := a.keep(ctx, tenant, result); err != nil {
		return err
	}
	return a.recordLatest(ctx, tenant, result, latest)
}

// keep stores result under its identifier when the Appraiser has a results
// store. A result that cannot be kept is not handed out: a decision could
// not name it.
func (a *Appraiser) keep(ctx context.Context, tenant string, result *AttestationResult) error {
	if a.results == nil {
		return nil
	}
	if err := a.results.Keep(ctx, tenant, result); err != nil {
		return fmt.Errorf("attestation result: keep: %w", err)
	}
	return nil
}

// latestRecord is what the results store needs to record a result as the
// latest of its attestation key: the subject of the verified leaf's DER and
// the quote's clock.
type latestRecord struct {
	subject string
	clock   QuoteClock
}

// recordLatest records result as the latest of its attestation key, when
// the appraisal verified a quote and the Appraiser has a results store. It
// runs after the result is final and kept; a result that cannot be
// recorded fails the appraisal.
func (a *Appraiser) recordLatest(ctx context.Context, tenant string, result *AttestationResult, latest *latestRecord) error {
	if a.results == nil || latest == nil {
		return nil
	}
	return a.results.recordSubject(ctx, tenant, latest.subject, result, latest.clock)
}

// Results returns the store the Appraiser records and keeps results in;
// nil when it has none.
func (a *Appraiser) Results() *Results {
	return a.results
}

// ErrUnsupportedResultFormat reports a result whose format version is not
// ResultFormatVersion: a stored one is not read and a new one is not stored.
var ErrUnsupportedResultFormat = errors.New("attestation results: unsupported result format version")

// appraiseQuote is AppraiseQuote, also returning the PCRs the baseline found
// divergent, which a host appraiser reports in detail. host's launch
// registers are extended at container launch, so the event-log replay leaves
// them to the baseline; registers only the submitted launch log names are
// judged there as any other. refusedLog answers a submitted launch log of an
// unregistered format, which host then does not carry.
func (a *Appraiser) appraiseQuote(ctx context.Context, tenant string, req *AppraiseQuoteRequest, host *HostEvidence, refusedLog []AppraisalCheck) (*AttestationResult, []pcrDivergence, []PCRDivergence, *latestRecord, error) {
	if req == nil {
		return nil, nil, nil, nil, ErrNilRequest
	}
	launchPCRs := trustedLaunchPCRs(host)
	// A reference-values name that can never name a record is refused
	// before any result exists: the result, kept by its identifier, would
	// otherwise carry the caller's name at request size. So is every quote
	// while no TPM format is registered, with or without an attestation key
	// certificate.
	if err := a.refusedRequest(req); err != nil {
		return nil, nil, nil, nil, err
	}
	now := a.now()
	id, err := newResultID()
	if err != nil {
		return nil, nil, nil, nil, err
	}
	result := &AttestationResult{
		ID: id, FormatVersion: ResultFormatVersion, PlatformClass: PlatformClassTPM,
		AppraisedAt: now.UTC(), ReferenceValues: req.ReferenceValues,
	}
	// A submitted launch log of an unregistered format is not read, so it
	// proves no launch history: the coverage says so, as for any other log
	// that proves none, and is not left empty as if no log was submitted.
	if len(refusedLog) > 0 {
		result.LaunchCoverage = LaunchCoverageUnproven
	}

	// withdrawn is the one read of the platform trust-root store the AK
	// check judged by and result.TrustRootLists reports: the root class is
	// read from the same snapshot, never from a second read a list update
	// could have moved.
	var withdrawn map[string]struct{}
	akKey, akLeaf, akCheck, anchor, err := a.appraiseAKCertificate(ctx, tenant, req.AKCertificatePEM, now, result, &withdrawn)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	if akLeaf != nil && akCheck.Outcome == AppraisalPass {
		rootClass, err := a.rootClass(ctx, tenant, akLeaf, req.EKCertificatePEM, now, withdrawn)
		if err != nil {
			return nil, nil, nil, nil, err
		}
		if req.platformTPM && rootClass == claims.RootVirtual {
			akKey, akCheck, anchor = nil, virtualAKCheck(), ""
		} else {
			result.RootClass = rootClass
		}
	}
	result.Checks = append(result.Checks, akCheck)
	result.TrustAnchor = anchor

	// Bound the caller's PCR set before it is copied or rendered into any
	// diagnostic: a TPM bank holds at most maxQuotedPCRs registers.
	// An invalid set is a forged quote: the checks already run keep their
	// verdicts in the result.
	if reason := invalidPCRSet(req.PCRs); reason != "" {
		result.Checks = append(result.Checks, AppraisalCheck{Name: AppraisalCheckQuote, Outcome: AppraisalForged, Reason: reason})
		// A supplied IMA list is still appraised, with no verified quote:
		// the result tells a list that could not be anchored from no list.
		// The named reference values are looked up as for any other quote
		// failure, so the list's files are still compared with them and a
		// mismatch is named (#3395).
		if req.IMALog != nil {
			baseline, _, manifest, err := a.appraiseBaseline(ctx, tenant, req.ReferenceValues, nil, map[int][]byte{}, host, judgedRegisters{imaList: true}, nil, result)
			if err != nil {
				return nil, nil, nil, nil, err
			}
			result.Checks = append(result.Checks, baseline, replayIMA(req.IMALog, nil, nil).judge(manifest, result))
		}
		// A submitted launch log is answered too: a client reads a result
		// without the launch-log check as one of a server that never read
		// the log, and would discard this verdict.
		if host != nil && host.LaunchLog != nil {
			result.Checks = append(result.Checks, unquotedLaunchLogCheck(host.LaunchLog))
			result.LaunchCoverage = LaunchCoverageUnproven
		}
		result.Checks = append(result.Checks, refusedLog...)
		finishVerdict(result)
		return result, nil, nil, nil, nil
	}
	proven := make(map[int][]byte, len(req.PCRs))
	for idx, value := range req.PCRs {
		proven[int(idx)] = value
	}

	var quote *evidence.Quote
	if akKey == nil {
		result.Checks = append(result.Checks, absentCheck(AppraisalCheckQuote, "not evaluated: no verified attestation key"))
	} else {
		q, qErr := evidence.VerifyQuote(evidence.QuoteInput{
			Attest:         req.Quote,
			Signature:      req.Signature,
			Key:            akKey,
			QualifyingData: req.Nonce,
			PCRs:           proven,
		})
		result.Checks = append(result.Checks, evidenceCheck(AppraisalCheckQuote, qErr))
		if qErr == nil {
			quote = q
		}
	}

	// The IMA list is replayed before the firmware event log and the
	// baseline: register 10 is left out of the event log's replay and of the
	// fixed comparison only when the list itself is judged. A present list
	// is always parsed, an empty one included.
	var ima *imaAppraisal
	if req.IMALog != nil {
		ima = replayIMA(req.IMALog, quote, proven)
	}
	judged := judgedRegisters{launch: launchPCRsFromReset(host), ima: ima != nil && ima.judged, imaList: ima != nil, imaAtReset: atResetValue(proven[evidence.IMAPCR])}
	eventLogCheck, replay := appraiseEventLog(req.EventLog, quote, proven, judged.eventLogExcluded(launchPCRs), judged.ima, judged.imaUnjudged(launchPCRs))
	if replay != nil && host != nil && host.launchLogSubmitted {
		replay.hidden = undeclaredLaunchRegisters(proven, launchPCRs, a.launchRegisters)
	}
	result.Checks = append(result.Checks, eventLogCheck)

	baseline, divergences, manifest, err := a.appraiseBaseline(ctx, tenant, req.ReferenceValues, quote, proven, host, judged, replay, result)
	if err != nil {
		return nil, nil, nil, nil, err
	}
	baseline = judgeUEFI(replay, baseline, result)
	result.Checks = append(result.Checks, baseline)
	if ima != nil {
		result.Checks = append(result.Checks, ima.judge(manifest, result))
	}

	// The launch-log verdict is part of the result before it is recorded:
	// a forged log must never leave a verified result behind it.
	var launchDivergences []PCRDivergence
	if host != nil && host.LaunchLog != nil {
		// Registers no verified quote vouches for prove nothing either way:
		// a replay that differs from them is not evidence of forgery.
		launchCheck := AppraisalCheck{Name: AppraisalCheckLaunchLog, Outcome: AppraisalPass}
		if quote == nil {
			launchCheck = unquotedLaunchLogCheck(host.LaunchLog)
		} else if failure := appraiseLaunchLog(host, quote.Selected); failure != nil {
			launchCheck.Outcome = AppraisalOutcome(failure.Outcome)
			launchCheck.Reason = failure.Reason
			launchDivergences = failure.PCRs
		} else {
			launchCheck.Reason = launchLogScope(host, quote.Selected)
			// Only a log that replays to the registers a verified quote
			// vouches for proves its launches, and only when every logged
			// launch register the quote selects is replayed: a partial
			// replay leaves the launches unset.
			if host.launchPCRsFromLog {
				launchCheck.Reason += "; no launch register is configured, so the log proves no launch"
			} else if launchLogFullyReplayed(host, quote.Selected) {
				result.LaunchEntries, result.PolicyExceptions = provenLaunches(host)
				result.LaunchCoverage = launchCoverage(host)
				if resettableLaunchRegister(host.LaunchPCRs) {
					launchCheck.Reason += "; a launch register is resettable, so launches before its last reset are unproven"
				}
			}
		}
		// A log that proves no launch history says so in a field, not only in
		// the reason: an empty exception list is then never read as a clean
		// history.
		if result.LaunchCoverage == "" {
			result.LaunchCoverage = LaunchCoverageUnproven
		}
		result.Checks = append(result.Checks, launchCheck)
	}
	result.Checks = append(result.Checks, refusedLog...)

	finishVerdict(result)
	// Only a quote that verified carries a clock the results store can
	// order by. The caller records it as the latest only after the result
	// is final and kept by its identifier (recordLatest).
	var latest *latestRecord
	if quote != nil {
		// The result is recorded under the leaf the verification used, never
		// under whatever block the caller put first.
		latest = &latestRecord{subject: derSubject(akLeaf.Raw), clock: QuoteClock{
			ResetCount:   quote.Clock.ResetCount,
			RestartCount: quote.Clock.RestartCount,
			Clock:        quote.Clock.Clock,
		}}
	}
	return result, divergences, launchDivergences, latest, nil
}

// invalidPCRSet returns why a caller's PCR set cannot be a quoted bank (more
// registers than a bank holds, or an index outside it), or "" when it can.
// The reason is bounded: it names at most one index.
func invalidPCRSet(pcrs map[uint32][]byte) string {
	if len(pcrs) > maxQuotedPCRs {
		return fmt.Sprintf("%d PCR values exceed the %d a TPM bank holds", len(pcrs), maxQuotedPCRs)
	}
	for idx := range pcrs {
		if idx >= maxQuotedPCRs {
			return fmt.Sprintf("PCR index %d is outside the bank [0,%d]", idx, maxQuotedPCRs-1)
		}
	}
	return ""
}

// finishVerdict sets Verified and CryptographicFailure from the checks: the
// result is verified only when no check is forged or absent.
func finishVerdict(result *AttestationResult) {
	result.Verified = true
	for _, check := range result.Checks {
		switch check.Outcome {
		case AppraisalForged:
			result.Verified = false
			result.CryptographicFailure = true
		case AppraisalAbsent:
			result.Verified = false
		}
	}
}

// ErrIMALogIgnored reports a response that carries no ima-log check to a
// request that carried an IMA measurement list: the server did not
// appraise the list (a server that predates it ignores the member), so
// its verdict says nothing about the os layer.
var ErrIMALogIgnored = errors.New("appraisal: the response carries no ima-log check; the server did not appraise the IMA measurement list")

// ErrIMALogVerdictContradicted reports a verified response whose ima-log
// check did not pass: a verdict that affirms an os layer the server could not
// judge, or judged forged, is never accepted (#3395).
var ErrIMALogVerdictContradicted = errors.New("appraisal: the response is verified but its ima-log check did not pass")

// CheckIMALogAcknowledged returns ErrIMALogIgnored when req carries an IMA
// list and result is nil, has no ima-log check, or has any whose outcome is
// skipped or unknown; it returns ErrIMALogVerdictContradicted when result is
// verified and any of its ima-log checks is not a pass. A client calls it on every
// response before it accepts a verdict: during a rolling upgrade an older
// server returns a verified result that never read the list.
func CheckIMALogAcknowledged(req *AppraiseQuoteRequest, result *AttestationResult) error {
	if req == nil || req.IMALog == nil {
		return nil
	}
	if result == nil {
		return ErrIMALogIgnored
	}
	// Every ima-log check counts: a passing one never hides another of
	// the same response that did not pass.
	seen, contradicted := false, false
	for _, check := range result.Checks {
		if check.Name != AppraisalCheckIMALog {
			continue
		}
		seen = true
		switch check.Outcome {
		case AppraisalPass:
		case AppraisalForged, AppraisalAbsent:
			contradicted = contradicted || result.Verified
		default:
			// Skipped or an outcome this client does not know: the
			// server did not judge the list.
			return ErrIMALogIgnored
		}
	}
	switch {
	case !seen:
		return ErrIMALogIgnored
	case contradicted:
		return ErrIMALogVerdictContradicted
	}
	return nil
}

// appraiseAKCertificate chains the AK certificate to the tenant's ak-root
// endorsements, when a registered TPM format anchors in them. It returns the
// certified key when the check passes.
func (a *Appraiser) appraiseAKCertificate(ctx context.Context, tenant string, chainPEM []byte, now time.Time, result *AttestationResult, withdrawnOut *map[string]struct{}) (crypto.PublicKey, *x509.Certificate, AppraisalCheck, string, error) {
	if len(chainPEM) == 0 {
		return nil, nil, absentCheck(AppraisalCheckAKCertificate, "no attestation key certificate in evidence"), "", nil
	}
	if !a.anchorsKind(EndorsementAKRoot) {
		return nil, nil, absentCheck(AppraisalCheckAKCertificate, "no registered TPM evidence format anchors in an ak-root endorsement; the attestation key certificate cannot be chained"), "", nil
	}
	roots, err := a.loadEndorsements(ctx, tenant, EndorsementAKRoot)
	if err != nil {
		return nil, nil, AppraisalCheck{}, "", err
	}
	if len(roots) == 0 {
		return nil, nil, absentCheck(AppraisalCheckAKCertificate, "no ak-root endorsement is stored; the attestation key certificate cannot be chained"), "", nil
	}
	withdrawn, positions, err := a.withdrawnPlatformRoots(ctx)
	if err != nil {
		return nil, nil, AppraisalCheck{}, "", err
	}
	result.TrustRootLists = positions
	*withdrawnOut = withdrawn
	pool := x509.NewCertPool()
	anchors := make(map[string]string, len(roots))
	anchored, skipped := 0, 0
	for _, root := range roots {
		// PutEndorsement only stores a parseable CA certificate; a record
		// that no longer parses anchors nothing and is passed over.
		cert, err := parseCertificatePEM(root.CertificatePEM)
		if err != nil {
			continue
		}
		fingerprint := truststore.Fingerprint(cert)
		if _, isWithdrawn := withdrawn[fingerprint]; isWithdrawn {
			skipped++
			continue
		}
		pool.AddCert(cert)
		if _, named := anchors[fingerprint]; !named {
			anchors[fingerprint] = root.Name
		}
		anchored++
	}
	if anchored == 0 && skipped > 0 {
		return nil, nil, absentCheck(AppraisalCheckAKCertificate, "every ak-root endorsement is withdrawn: the platform trust-root store holds it in quarantine or has removed it"), "", nil
	}
	leaf, extra, err := evidence.ParseCertificatesPEM(chainPEM)
	if err != nil {
		return nil, nil, AppraisalCheck{Name: AppraisalCheckAKCertificate, Outcome: AppraisalForged, Reason: "attestation key certificate does not parse: " + err.Error()}, "", nil
	}
	// A withdrawn certificate establishes nothing as a supplied
	// intermediate either: a path through it is no path, whichever
	// still-endorsed root it ends at.
	extra = withoutWithdrawn(extra, withdrawn)
	key, root, err := akchain.Verify(leaf, extra, akchain.Options{Roots: pool, Now: now})
	if err != nil {
		return nil, nil, evidenceCheck(AppraisalCheckAKCertificate, err), "", nil
	}
	// The anchor is the root of the path that admitted the key, so the
	// reported basis names the endorsement the verification itself used.
	return key, leaf, AppraisalCheck{Name: AppraisalCheckAKCertificate, Outcome: AppraisalPass}, anchors[truststore.Fingerprint(root)], nil
}

// rootClass reads the root class of the verified attestation key ak from
// certificates only: ak itself and the EK certificate chain ekPEM, which
// counts only when ak names it. The virtual TPM policy is read first: a
// certificate that carries it is a virtual TPM's whatever it chains to.
// An EK under the endorsement intermediate or one of the tenant's own
// endorsement intermediates is platform-rooted, read before any ek-root;
// one under a tenant's ek-root (a TPM manufacturer's CA) hardware-rooted. Anything else,
// and an AK with no EK tied to it, has no class.
func (a *Appraiser) rootClass(ctx context.Context, tenant string, ak *x509.Certificate, ekPEM []byte, now time.Time, withdrawn map[string]struct{}) (claims.RootClass, error) {
	if evidence.HasVirtualTPMPolicy(ak) {
		return claims.RootVirtual, nil
	}
	if len(ekPEM) == 0 {
		return "", nil
	}
	ek, chain, err := evidence.ParseEKCertificateChain(ekPEM)
	if err != nil || !akNamesEK(ak, ek) {
		return "", nil
	}
	if evidence.HasVirtualTPMPolicy(ek) {
		return claims.RootVirtual, nil
	}
	// The platform trust-root store is authoritative over the endorsement
	// intermediate as over the ek-roots: one it holds in quarantine or has
	// removed establishes nothing. withdrawn is the snapshot the AK check
	// read, so the class is judged by the lists the result reports.
	// Nor does one establish anything as a supplied intermediate: a path
	// through a withdrawn certificate is no path, whichever root it ends at.
	chain = withoutWithdrawn(chain, withdrawn)
	// The platform's issuers are read before any manufacturer root: the
	// CA's endorsement intermediate and the tenant's own, so an EK the
	// platform issued is platform-rooted even when the tenant endorses its
	// issuer as an ek-root.
	issuers := make([]*x509.Certificate, 0, 1)
	if a.endorsementIntermediate != nil {
		issuers = append(issuers, a.endorsementIntermediate)
	}
	if a.tenantEndorsementIntermediates != nil {
		own, revoked, err := a.tenantEndorsementIntermediates(ctx, tenant)
		if err != nil {
			return "", fmt.Errorf("resolve the tenant's endorsement intermediates: %w", err)
		}
		// An EK a revoked tenant intermediate issued is the platform's,
		// not a manufacturer's, and the revoked issuer grants it nothing:
		// it has no class, whatever root the tenant endorses above it.
		if revoked = withoutNil(revoked); len(revoked) > 0 {
			pool := x509.NewCertPool()
			for _, issuer := range revoked {
				pool.AddCert(issuer)
			}
			if evidence.VerifyEKCertificate(ek, chain, evidence.EKCertificateOptions{Roots: pool, Now: now}) == nil {
				return "", nil
			}
		}
		issuers = append(issuers, withoutNil(own)...)
	}
	if issuers = withoutWithdrawn(issuers, withdrawn); len(issuers) > 0 {
		pool := x509.NewCertPool()
		for _, issuer := range issuers {
			pool.AddCert(issuer)
		}
		if evidence.VerifyEKCertificate(ek, chain, evidence.EKCertificateOptions{Roots: pool, Now: now}) == nil {
			return claims.RootPlatformRooted, nil
		}
	}
	if !a.anchorsKind(EndorsementEKRoot) {
		return "", nil
	}
	roots, err := a.loadEndorsements(ctx, tenant, EndorsementEKRoot)
	if err != nil {
		return "", err
	}
	if len(roots) == 0 {
		return "", nil
	}
	pool := x509.NewCertPool()
	for _, root := range roots {
		cert, err := parseCertificatePEM(root.CertificatePEM)
		if err != nil {
			continue
		}
		if _, isWithdrawn := withdrawn[truststore.Fingerprint(cert)]; isWithdrawn {
			continue
		}
		pool.AddCert(cert)
	}
	if evidence.VerifyEKCertificate(ek, chain, evidence.EKCertificateOptions{Roots: pool, Now: now}) == nil {
		return claims.RootHardwareRooted, nil
	}
	return "", nil
}

// withoutNil returns the certificates of certs that are not nil.
func withoutNil(certs []*x509.Certificate) []*x509.Certificate {
	kept := make([]*x509.Certificate, 0, len(certs))
	for _, cert := range certs {
		if cert != nil {
			kept = append(kept, cert)
		}
	}
	return kept
}

// withoutWithdrawn returns the certificates of chain whose fingerprints
// withdrawn does not hold. A nil entry is no certificate and is dropped.
func withoutWithdrawn(chain []*x509.Certificate, withdrawn map[string]struct{}) []*x509.Certificate {
	kept := make([]*x509.Certificate, 0, len(chain))
	for _, cert := range chain {
		if cert == nil {
			continue
		}
		if _, isWithdrawn := withdrawn[truststore.Fingerprint(cert)]; !isWithdrawn {
			kept = append(kept, cert)
		}
	}
	return kept
}

var (
	// oidSubjectAltName is the subjectAltName extension (RFC 5280).
	oidSubjectAltName = asn1.ObjectIdentifier{2, 5, 29, 17}
	// oidPermanentIdentifier is id-on-permanentIdentifier (RFC 4043).
	oidPermanentIdentifier = asn1.ObjectIdentifier{1, 3, 6, 1, 5, 5, 7, 8, 3}
	// oidTCGOnEKPermIDSha256 is tcg-on-ekPermIdSha256: a permanent
	// identifier under this assigner is the SHA-256 of an EK certificate.
	oidTCGOnEKPermIDSha256 = asn1.ObjectIdentifier{2, 23, 133, 12, 1}
)

// akNamesEK reports whether the AK certificate ak names the EK certificate
// ek: its one permanentIdentifier is the hex SHA-256 of ek's DER (TCG
// permanent identifier of the EK certificate).
func akNamesEK(ak, ek *x509.Certificate) bool {
	id, ok := permanentIdentifier(ak)
	if !ok {
		return false
	}
	want := sha256.Sum256(ek.Raw)
	return subtle.ConstantTimeCompare([]byte(id), []byte(hex.EncodeToString(want[:]))) == 1
}

// permanentIdentifier returns the value of the one permanentIdentifier
// otherName in cert's subjectAltName whose assigner is
// tcg-on-ekPermIdSha256; ok is false when there is none, more than one, or
// the extension does not parse.
func permanentIdentifier(cert *x509.Certificate) (id string, ok bool) {
	for _, ext := range cert.Extensions {
		if !ext.Id.Equal(oidSubjectAltName) {
			continue
		}
		var names asn1.RawValue
		if rest, err := asn1.Unmarshal(ext.Value, &names); err != nil || len(rest) > 0 {
			return "", false
		}
		for in := names.Bytes; len(in) > 0; {
			var name asn1.RawValue
			rest, err := asn1.Unmarshal(in, &name)
			if err != nil {
				return "", false
			}
			in = rest
			// otherName is GeneralName CHOICE [0].
			if name.Class != asn1.ClassContextSpecific || name.Tag != 0 {
				continue
			}
			var typeID asn1.ObjectIdentifier
			value, err := asn1.Unmarshal(name.Bytes, &typeID)
			if err != nil {
				return "", false
			}
			if !typeID.Equal(oidPermanentIdentifier) {
				continue
			}
			var wrapped asn1.RawValue
			if _, err := asn1.Unmarshal(value, &wrapped); err != nil {
				return "", false
			}
			var permanent struct {
				IdentifierValue string                `asn1:"optional,utf8"`
				Assigner        asn1.ObjectIdentifier `asn1:"optional"`
			}
			if _, err := asn1.Unmarshal(wrapped.Bytes, &permanent); err != nil {
				return "", false
			}
			// Only the tcg-on-ekPermIdSha256 assigner makes the value an EK
			// certificate digest; an identifier under any other assigner, or
			// none, names something else.
			if !permanent.Assigner.Equal(oidTCGOnEKPermIDSha256) {
				continue
			}
			if permanent.IdentifierValue == "" || id != "" {
				return "", false
			}
			id = permanent.IdentifierValue
		}
	}
	return id, id != ""
}

// The withdrawals reach an appraisal built on this Appraiser's anchors (the
// vTPM appraisal) through the internal withdrawals package, never through
// an exported method: the SDK aliases Appraiser, and the SPEC names no
// public operation that enumerates the withdrawn fingerprints.
func init() {
	withdrawals.Register(func(ctx context.Context, appraiser any) (withdrawals.Snapshot, error) {
		a, ok := appraiser.(*Appraiser)
		if !ok || a == nil {
			return withdrawals.Snapshot{}, fmt.Errorf("withdrawals: %T is no appraisal appraiser", appraiser)
		}
		withdrawn, positions, err := a.withdrawnPlatformRoots(ctx)
		if err != nil {
			return withdrawals.Snapshot{}, err
		}
		return withdrawals.Snapshot{Owner: a, Withdrawn: withdrawn, Positions: positions}, nil
	})
}

// withdrawnPlatformRoots returns the fingerprints the platform trust-root
// store holds in quarantine or has removed, read afresh on each appraisal
// so a withdrawal takes effect at once, and the positions of the root
// lists those withdrawals come from. With no store configured it returns
// none.
//
// The positions must name the lists the withdrawals were taken from: a
// newer list may restore a root an older one withdrew, so a position read
// apart from the withdrawals could report a list the verdict was not
// judged by. A store that can is read once, as one snapshot (the
// trust-root store's own reader through rootsnapshot, or a store's own
// PlatformRootSnapshot method). A list-aware store without one is read by
// positionedWithdrawals; a plain PlatformRootLister is read by
// listedWithdrawals and reports no positions.
func (a *Appraiser) withdrawnPlatformRoots(ctx context.Context) (map[string]struct{}, []truststore.RootListPosition, error) {
	if a.platformRoots == nil {
		return nil, nil, nil
	}
	// An appraisal that is one step of a larger one (the vTPM appraisal's
	// VM quote) judges by the snapshot its other steps were judged by.
	if snap, ok := withdrawals.SnapshotFor(ctx, a); ok {
		positions, _ := snap.Positions.([]truststore.RootListPosition)
		return snap.Withdrawn, positions, nil
	}
	var (
		quarantined, removed []string
		positions            []truststore.RootListPosition
		err                  error
	)
	switch roots := a.platformRoots.(type) {
	case *truststore.DAOStore:
		var snap rootsnapshot.Snapshot[truststore.RootListPosition]
		snap, err = rootsnapshot.Read[truststore.RootListPosition](ctx, roots)
		quarantined, removed, positions = snap.Quarantined, snap.Removed, snap.Positions
	case platformRootSnapshotter:
		quarantined, removed, positions, err = roots.PlatformRootSnapshot(ctx)
	case truststore.RootListPositioner:
		// A list-aware store without a snapshot method (an adapter
		// embedding *truststore.DAOStore): its withdrawals are judged by
		// its lists, so the verdict reports their positions, read on both
		// sides of the withdrawals.
		quarantined, removed, positions, err = positionedWithdrawals(ctx, a.platformRoots, roots)
	default:
		quarantined, removed, err = listedWithdrawals(roots)
	}
	if err != nil {
		return nil, nil, &StoreError{Op: "list", Key: "platform trust roots", Err: err}
	}
	return withdrawnSet(quarantined, removed), positions, nil
}

// platformRootSnapshotter is a platform trust-root store that reads its
// quarantined roots, withdrawals and list positions together (as
// rootsnapshot.Read reads a DAOStore). A store of any package implements it
// with public types: the fingerprints of the quarantined roots, those of
// the roots withdrawn for the attestation-key judgement, and the positions
// of the lists held, sorted by purpose, all read from one state of the
// store.
type platformRootSnapshotter interface {
	PlatformRootSnapshot(ctx context.Context) (quarantined, removed []string, positions []truststore.RootListPosition, err error)
}

// listedWithdrawals reads the withdrawals of a store that has no snapshot
// method: the quarantine, then the removals, then the quarantine again. A
// root withdrawn throughout the read that moves once between the
// quarantine and the removals is in one of the three reads, whichever way
// it moves. A root moving back and forth during one read can still be
// missed: a store whose roots can is read through PlatformRootSnapshot
// instead.
// maxPositionedReads bounds the reads of positionedWithdrawals.
const maxPositionedReads = 5

// positionedWithdrawals reads the withdrawals of a list-aware store that has
// no snapshot method, and the positions of the lists they are judged by:
// the positions are read before and after the withdrawals, and the read is
// made again until they are the same, so the positions reported name the
// lists held throughout the read. An error reading them, or lists that
// change during every read, fails the appraisal: a list-governed verdict
// is never reported without its position (docs/SPEC.md
// trust-root-list-sync).
func positionedWithdrawals(ctx context.Context, roots truststore.PlatformRootLister, lists truststore.RootListPositioner) (quarantined, removed []string, positions []truststore.RootListPosition, err error) {
	for attempt := 0; attempt < maxPositionedReads; attempt++ {
		if err := ctx.Err(); err != nil {
			return nil, nil, nil, err
		}
		before, err := lists.RootListPositions()
		if err != nil {
			return nil, nil, nil, err
		}
		quarantined, removed, err = listedWithdrawals(roots)
		if err != nil {
			return nil, nil, nil, err
		}
		after, err := lists.RootListPositions()
		if err != nil {
			return nil, nil, nil, err
		}
		if slices.EqualFunc(before, after, sameRootListPosition) {
			return quarantined, removed, judgedPositions(after), nil
		}
	}
	return nil, nil, nil, errors.New("trust-root lists changed during every read")
}

// sameRootListPosition reports whether a and b name the same list.
func sameRootListPosition(a, b truststore.RootListPosition) bool {
	return a.Purpose == b.Purpose && a.Authority == b.Authority && a.Sequence == b.Sequence && a.Digest == b.Digest && a.IssuedAt.Equal(b.IssuedAt)
}

// judgedPositions returns the positions of the lists an attestation-key
// judgement reads, the quarantine list and the tpm-manufacturer list, as a
// trust-root store snapshot reports them; nil when none is held.
func judgedPositions(positions []truststore.RootListPosition) []truststore.RootListPosition {
	var judged []truststore.RootListPosition
	for _, position := range positions {
		if position.Purpose == truststore.PurposeSynced || position.Purpose == truststore.PurposeTPMManufacturer {
			judged = append(judged, position)
		}
	}
	return judged
}

func listedWithdrawals(roots truststore.PlatformRootLister) (quarantined, removed []string, err error) {
	before, err := roots.CertificatesByPurpose(truststore.PurposeSynced)
	if err != nil {
		return nil, nil, err
	}
	if removed, err = roots.RemovedFingerprints(); err != nil {
		return nil, nil, err
	}
	after, err := roots.CertificatesByPurpose(truststore.PurposeSynced)
	if err != nil {
		return nil, nil, err
	}
	for _, cert := range append(before, after...) {
		if cert != nil {
			quarantined = append(quarantined, truststore.Fingerprint(cert))
		}
	}
	return quarantined, removed, nil
}

// withdrawnSet returns the quarantined and the removed fingerprints as one
// set.
func withdrawnSet(quarantined, removed []string) map[string]struct{} {
	withdrawn := make(map[string]struct{}, len(quarantined)+len(removed))
	for _, fingerprint := range quarantined {
		withdrawn[fingerprint] = struct{}{}
	}
	for _, fingerprint := range removed {
		withdrawn[fingerprint] = struct{}{}
	}
	return withdrawn
}

// appraiseEventLog replays the optional event log against the quoted boot
// PCRs: every quoted register except launchPCRs. imaUnjudged is set when
// register 10 is among launchPCRs only because the request carries an IMA
// list that was not judged: an extension of register 10 the log records is
// then an unverified history, and the check is not evaluated unless the
// log's own replay of register 10 reproduces the quoted value (#3471).
// When the replay reproduces the registers it judges it also returns the
// replay, against which a stage table's events are compared; otherwise the
// replay is nil.
func appraiseEventLog(eventLog []byte, quote *evidence.Quote, proven map[int][]byte, launchPCRs []uint32, imaJudged, imaUnjudged bool) (AppraisalCheck, *bootReplay) {
	if len(eventLog) == 0 {
		return AppraisalCheck{Name: AppraisalCheckEventLog, Outcome: AppraisalSkipped, Reason: "no event log in evidence"}, nil
	}
	if quote == nil {
		return absentCheck(AppraisalCheckEventLog, "not evaluated: the quote did not verify"), nil
	}
	log, err := evidence.ParseEventLog(eventLog)
	if err != nil {
		return AppraisalCheck{Name: AppraisalCheckEventLog, Outcome: AppraisalForged, Reason: err.Error()}, nil
	}
	if imaJudged && extendsRegister(log, evidence.IMAPCR, quote.Bank) {
		// A judged IMA list replays register 10 from its reset value to
		// the quoted value: a firmware log that records an extension of
		// the register states another history of it, and the two never
		// both pass (#3395).
		return AppraisalCheck{Name: AppraisalCheckEventLog, Outcome: AppraisalForged, Reason: "the event log records an extension of register 10, whose quoted value the IMA measurement list replays from its reset value"}, nil
	}
	boot := bootPCRs(proven, launchPCRs)
	gap := false
	if value, quoted := proven[evidence.IMAPCR]; imaUnjudged && quoted && extendsRegister(log, evidence.IMAPCR, quote.Bank) {
		// The firmware log records an extension of register 10 that no
		// judged list replaces: only a replay that reaches the quoted
		// value establishes that history; anything else is a gap the boot
		// verdict carries. A register 10 the quote does not select is in
		// no verdict, so its history leaves no gap either.
		if evidence.VerifyEventLog(log, quote.Bank, map[int][]byte{evidence.IMAPCR: value}) == nil {
			boot[evidence.IMAPCR] = value
		} else {
			gap = true
		}
	}
	const gapReason = "not evaluated: the event log records an extension of register 10, and neither a judged IMA measurement list nor the log's own replay establishes the quoted value of it"
	if len(boot) == 0 {
		if gap {
			return absentCheck(AppraisalCheckEventLog, gapReason), nil
		}
		return AppraisalCheck{Name: AppraisalCheckEventLog, Outcome: AppraisalSkipped, Reason: "no quoted register is one the boot event log records"}, nil
	}
	if err := evidence.VerifyEventLog(log, quote.Bank, boot); err != nil {
		return evidenceCheck(AppraisalCheckEventLog, err), nil
	}
	if gap {
		return absentCheck(AppraisalCheckEventLog, gapReason), nil
	}
	return evidenceCheck(AppraisalCheckEventLog, nil), &bootReplay{log: log, bank: quote.Bank, registers: boot}
}

// extendsRegister reports whether log records an event that extends
// register idx (any event but EV_NO_ACTION) in bank, the quoted bank: an
// extension recorded only in another bank states nothing about the quoted
// register, and a log without the bank is left to VerifyEventLog, which
// reports it absent.
func extendsRegister(log *evidence.EventLog, idx int, bank tpm2.TPMAlgID) bool {
	for _, ev := range log.Events {
		if _, inBank := ev.Digests[bank]; ev.PCR == idx && ev.Type != evidence.EventNoAction && inBank {
			return true
		}
	}
	return false
}

// bootPCRs is proven without the launch registers: the registers the boot
// event log is authoritative for. A launch register is left out even when
// the log carries events for it, because the runtime's extension is never in
// the log; the baseline judges that register against the signed reference
// values instead.
func bootPCRs(proven map[int][]byte, launchPCRs []uint32) map[int][]byte {
	boot := make(map[int][]byte, len(proven))
	for idx, value := range proven {
		boot[idx] = value
	}
	for _, idx := range launchPCRs {
		delete(boot, int(idx))
	}
	return boot
}

// appraiseBaseline compares the proven PCRs with the named reference values,
// re-verifying their signature against the current endorsements first. It
// returns the verified reference values, nil when none verified, for the
// checks that read their other entries. The registers judged names are
// judged by a check of their own and left out of the fixed comparison.
// replay is the boot event log's replay, against which a stage table's
// events are compared.
func (a *Appraiser) appraiseBaseline(ctx context.Context, tenant, name string, quote *evidence.Quote, proven map[int][]byte, host *HostEvidence, judged judgedRegisters, replay *bootReplay, result *AttestationResult) (AppraisalCheck, []pcrDivergence, *refvalue.Manifest, error) {
	if name == "" {
		return absentCheck(AppraisalCheckBaseline, "no reference values named"), nil, nil, nil
	}
	if err := ValidateName(name); err != nil {
		return absentCheck(AppraisalCheckBaseline, err.Error()), nil, nil, nil
	}
	record, err := a.store.GetReferenceValues(ctx, tenant, name)
	if err != nil {
		var missing *RecordNotFoundError
		if errors.As(err, &missing) {
			return absentCheck(AppraisalCheckBaseline, missing.Error()), nil, nil, nil
		}
		return AppraisalCheck{}, nil, nil, err
	}
	manifest, err := a.verifyReferenceValues(ctx, tenant, record.Repository, record.SignedCoRIM)
	if err != nil {
		var rejected *ReferenceValuesRejectedError
		if errors.As(err, &rejected) {
			return absentCheck(AppraisalCheckBaseline, "reference values are no longer endorsed: "+rejectionReason(rejected)), nil, nil, nil
		}
		return AppraisalCheck{}, nil, nil, err
	}
	result.ManifestID, result.Signer, result.BaselineSource = manifest.ID, manifest.Signer, BaselineSourceSigned
	if quote == nil {
		return absentCheck(AppraisalCheckBaseline, "not evaluated: the quote did not verify"), nil, manifest, nil
	}
	// The reference digests are compared with the quoted PCR values, so they
	// are taken in the selected bank's algorithm. quote.Hash is the signing
	// scheme's hash, which a TPM may pair with a bank of another size.
	bankHash, err := tpm2.TPMIAlgHash(quote.Bank).Hash()
	if err != nil {
		return absentCheck(AppraisalCheckBaseline, "quoted PCR bank names no supported hash: "+err.Error()), nil, manifest, nil
	}
	// A stage table's components are compared with the events the replayed
	// log holds at their positions, and the final values with the quote,
	// each on its own: an event that differs is reported by its stage, and a
	// final value the quote proves wrong is forged even when the components
	// cannot be judged. Stage claims are made only when both pass, and a
	// stage list that does not affirm (an unlisted event, a stage no report
	// binds) leaves the baseline absent: a caller that admits on Verified
	// alone never admits a boot whose stages the signed results do not
	// affirm. Its claims are kept, so the result says which stage it was.
	stages := carriesComponents(manifest)
	components := AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalPass}
	if stages {
		components = judgeComponents(manifest, bankHash, replay)
	}
	final, divergences := compareFinalValues(manifest, bankHash, proven, host, judged, stages)
	check := mergeBaseline(components, final)
	if stages && check.Outcome == AppraisalPass {
		result.FirmwareStages, result.BootStages = judgeStages(manifest, bankHash, replay)
		if unaffirmed := unaffirmedStages(result.FirmwareStages, result.BootStages); len(unaffirmed) > 0 {
			check = absentCheck(AppraisalCheckBaseline, "the stage table does not affirm the boot: "+joinStages(unaffirmed))
		}
	}
	return check, divergences, manifest, nil
}

// judgeComponents compares a stage table's components in bank with the
// events of replay. A table the bank cannot yield is absent.
func judgeComponents(manifest *refvalue.Manifest, bank crypto.Hash, replay *bootReplay) AppraisalCheck {
	if err := stageTableFault(manifest); err != nil {
		return absentCheck(AppraisalCheckBaseline, err.Error())
	}
	// A stored table is held to the digest rules of upload in every bank:
	// one stored before them, or written past PutReferenceValues, is not
	// judged in the quoted bank alone.
	if err := componentDigestFault(manifest); err != nil {
		return absentCheck(AppraisalCheckBaseline, err.Error())
	}
	components, uncovered, err := bankComponents(manifest, bank)
	if err != nil {
		return absentCheck(AppraisalCheckBaseline, err.Error())
	}
	check := compareComponents(components, replay)
	if len(uncovered) == 0 || check.Outcome == AppraisalForged {
		return check
	}
	if check.Outcome == AppraisalAbsent {
		uncovered = append([]string{check.Reason}, uncovered...)
	}
	return absentCheck(AppraisalCheckBaseline, joinStages(uncovered))
}

// bankComponents returns the components of manifest's stage table that
// carry a digest of bank, and names each stage entry that carries none. An
// uncovered stage cannot be judged in bank, but it never stops the covered
// ones being compared: a proven mismatch outranks missing coverage. An
// uncovered stage is returned as a component without a digest, so its
// event's presence is still checked.
func bankComponents(manifest *refvalue.Manifest, bank crypto.Hash) ([]refvalue.Component, []string, error) {
	var components []refvalue.Component
	var uncovered []string
	for _, rv := range manifest.ReferenceValues {
		if rv.Environment.Index == nil {
			continue
		}
		if !coversBank(rv, bank) {
			uncovered = append(uncovered, "stage "+strconv.Quote(rv.Environment.Model)+" has no "+bank.String()+" digest")
			// Its signed register and position still say where an event
			// must be: a component without a digest is checked for presence.
			for _, meas := range rv.Measurements {
				if meas.Key.Kind == refvalue.KeyKindUint && meas.Key.Uint < uint64(evidence.MaxEvents) {
					components = append(components, refvalue.Component{
						PCR: int(meas.Key.Uint), Ordinal: int(*rv.Environment.Index), Stage: rv.Environment.Model,
					})
				}
			}
			continue
		}
		entry := refvalue.Manifest{ReferenceValues: []refvalue.ReferenceValue{rv}}
		found, err := entry.ComponentDigests(bank)
		if err != nil {
			return nil, nil, err
		}
		components = append(components, found...)
	}
	return components, uncovered, nil
}

// coversBank reports whether every event measurement of rv carries a digest
// of bank.
func coversBank(rv refvalue.ReferenceValue, bank crypto.Hash) bool {
	for _, meas := range rv.Measurements {
		if meas.Key.Kind != refvalue.KeyKindUint {
			continue
		}
		covered := false
		for _, d := range meas.Digests {
			if h, ok := d.Hash(); ok && h == bank {
				covered = true
			}
		}
		if !covered {
			return false
		}
	}
	return true
}

// mergeBaseline joins the component and the final-value checks of one
// baseline. Either one proving a mismatch makes it forged, with both
// reasons when both do; otherwise a component check that did not pass
// (absent) decides, and then the final values.
func mergeBaseline(components, final AppraisalCheck) AppraisalCheck {
	switch {
	case components.Outcome == AppraisalPass:
		return final
	case components.Outcome == AppraisalForged && final.Outcome == AppraisalForged:
		return AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalForged, Reason: components.Reason + "; " + final.Reason}
	case final.Outcome == AppraisalForged:
		return final
	}
	return components
}

// compareFinalValues compares the proven PCRs with the reference values'
// final values in bankHash, judging launch registers by their logged
// launches, and returns the divergences a forged outcome found. stages is
// whether the manifest is a stage table: only then does a register the quote
// lacks wait for the registers it proves (see comparePCRs). A register-only
// baseline is judged as it was before stage tables.
func compareFinalValues(manifest *refvalue.Manifest, bankHash crypto.Hash, proven map[int][]byte, host *HostEvidence, judged judgedRegisters, stages bool) (AppraisalCheck, []pcrDivergence) {
	reference, err := manifest.PCRDigests(bankHash)
	if err != nil {
		return absentCheck(AppraisalCheckBaseline, err.Error()), nil
	}
	// A launch register the measurement log replays from reset is judged by
	// the launch-log check, not by a fixed cumulative digest. It must be
	// quoted, and the reference must list every one of its logged launches
	// (its from-reset value, or the register after the launches logged up
	// to it): log consistency alone does not authorize a launch, and a
	// multi-workload host lists every co-resident launch.
	// A launch register missing from the quote leaves the baseline absent;
	// under a stage table only after every register the quote does prove is
	// compared, so a missing register never hides a proven mismatch.
	var unquoted []int
	for idx := range judged.launch {
		if host == nil {
			continue
		}
		if _, quoted := proven[idx]; !quoted {
			if !stages {
				return absentCheck(AppraisalCheckBaseline, fmt.Sprintf("launch PCR %d is not in the quote", idx)), nil
			}
			unquoted = append(unquoted, idx)
			continue
		}
		unlisted := fmt.Sprintf("PCR %d launch measurement is not in the signed reference values", idx)
		listed, named := reference[idx]
		register := make([]byte, bankHash.Size())
		for i := range host.LaunchLog {
			e := &host.LaunchLog[i]
			if e.PCR != idx || e.Bank != host.PCRBank || e.Kind != MeasurementLogLaunch {
				continue
			}
			if !named {
				return AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalForged, Reason: unlisted}, nil
			}
			value := launchFromReset(bankHash, e.Measurement)
			register = extendRegister(bankHash, register, e.Measurement)
			if !admits(listed, value) && !admits(listed, register) {
				return AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalForged, Reason: unlisted},
					[]pcrDivergence{{Index: idx, Expected: listed, Quoted: value}}
			}
		}
	}
	// A list that replays to the quote replaces register 10's signed value
	// only when the same signed reference values carry an os file policy
	// to judge it with: a PCR-only manifest keeps its signed register 10,
	// whatever the list (an aggregate-only one included).
	if judged.ima && !hasOSFilePolicy(manifest) {
		judged.ima = false
	}
	if judged.any() {
		boot := make(map[int][][]byte, len(reference))
		for idx, value := range reference {
			if !judged.has(idx) {
				boot[idx] = value
			}
		}
		quoted := make(map[int][]byte, len(proven))
		for idx, value := range proven {
			if !judged.has(idx) {
				quoted[idx] = value
			}
		}
		if len(boot) == 0 && len(quoted) == 0 && len(judged.launch) == 0 {
			// Register 10 alone is compared with nothing here, so it
			// never makes the baseline pass.
			return absentCheck(AppraisalCheckBaseline, reasonNothingToCompare), nil
		}
		proven, reference = quoted, boot
	}
	// Launch registers alone were compared with the signed launch
	// measurements above: with nothing else to compare the baseline passes.
	check := AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalPass}
	var divergences []pcrDivergence
	if len(judged.launch) == 0 || len(proven) > 0 || len(reference) > 0 {
		check, divergences = comparePCRs(proven, reference, stages)
	}
	if len(unquoted) > 0 && check.Outcome != AppraisalForged {
		slices.Sort(unquoted)
		return absentCheck(AppraisalCheckBaseline, fmt.Sprintf("launch PCR %d is not in the quote", unquoted[0])), nil
	}
	return check, divergences
}

// LaunchNotApprovedError refuses a launch measurement the named signed
// reference values do not list on its register.
type LaunchNotApprovedError struct {
	ReferenceValues string
	PCR             int
}

func (e *LaunchNotApprovedError) Error() string {
	return fmt.Sprintf("launch measurement on PCR %d is not approved by the signed reference values %q", e.PCR, e.ReferenceValues)
}

// ApproveLaunch admits a launch measurement before its extend: the tenant's
// endorsed reference values name must list its from-reset value on pcr in
// bank. A refusal is a *LaunchNotApprovedError; a store failure is returned.
func (a *Appraiser) ApproveLaunch(ctx context.Context, tenant, name string, pcr int, bank crypto.Hash, measurement []byte) error {
	refused := &LaunchNotApprovedError{ReferenceValues: name, PCR: pcr}
	if name == "" || ValidateName(name) != nil {
		return refused
	}
	record, err := a.store.GetReferenceValues(ctx, tenant, name)
	if err != nil {
		var missing *RecordNotFoundError
		if errors.As(err, &missing) {
			return refused
		}
		return err
	}
	manifest, err := a.verifyReferenceValues(ctx, tenant, record.Repository, record.SignedCoRIM)
	if err != nil {
		var rejected *ReferenceValuesRejectedError
		if errors.As(err, &rejected) {
			return refused
		}
		return err
	}
	if !slices.Contains(referenceBanks, bank) {
		return refused
	}
	reference, err := manifest.PCRDigests(bank)
	if err != nil {
		return refused
	}
	listed, named := reference[pcr]
	if !named || !admits(listed, launchFromReset(bank, measurement)) {
		return refused
	}
	return nil
}

// launchFromReset is the value one launch of measurement leaves in a
// register at its reset value: H(zero || H(measurement)).
func launchFromReset(bankHash crypto.Hash, measurement []byte) []byte {
	return extendRegister(bankHash, make([]byte, bankHash.Size()), measurement)
}

// extendRegister is register extended with one launch of measurement:
// H(register || H(measurement)) in the bank's hash.
func extendRegister(bankHash crypto.Hash, register, measurement []byte) []byte {
	h := bankHash.New()
	h.Write(measurement)
	digest := h.Sum(nil)
	h = bankHash.New()
	h.Write(register)
	h.Write(digest)
	return h.Sum(nil)
}

// trustedLaunchPCRs returns the launch registers a trusted caller or the
// Appraiser's configuration names: only they steer the boot event-log replay
// and the baseline. Registers read off a submitted launch log are not among
// them, so a submitter never takes a register out of those checks.
func trustedLaunchPCRs(host *HostEvidence) []uint32 {
	if host == nil || host.launchPCRsFromLog {
		return nil
	}
	return host.LaunchPCRs
}

// launchPCRsFromReset returns the trusted launch registers the measurement
// log covers from reset: those with a launch entry in the quoted bank whose
// first entry is a launch or an anchor at the all-zero value. Without a
// launch log it returns nil.
func launchPCRsFromReset(host *HostEvidence) map[int]bool {
	if host == nil || host.LaunchLog == nil {
		return nil
	}
	var fromReset map[int]bool
	for _, pcr := range trustedLaunchPCRs(host) {
		idx := int(pcr)
		var first *MeasurementLogEntry
		launched := false
		for i := range host.LaunchLog {
			e := &host.LaunchLog[i]
			if e.PCR != idx || e.Bank != host.PCRBank {
				continue
			}
			if first == nil {
				first = e
			}
			if e.Kind == MeasurementLogLaunch {
				launched = true
				break
			}
		}
		if !launched {
			continue
		}
		if first.Kind != MeasurementLogLaunch && (first.Kind != MeasurementLogAnchor || !bytes.Equal(first.Base, make([]byte, len(first.Base)))) {
			continue
		}
		if fromReset == nil {
			fromReset = make(map[int]bool)
		}
		fromReset[idx] = true
	}
	return fromReset
}

// appraiseLaunchLog verifies the measurement log's chain, then replays it
// for each launch register the verified quote selected and compares it with
// the quoted value. A launch register outside selected, or one the log
// never records, is absent evidence. It returns nil without a log or when
// every launch register is quoted and replays.
func appraiseLaunchLog(ev *HostEvidence, selected []int) *HostAppraisalFailure {
	if ev.LaunchLog == nil {
		return nil
	}
	failure := &HostAppraisalFailure{Check: AppraisalCheckLaunchLog, Outcome: string(AppraisalForged)}
	// The sequence and hash chain are judged whatever registers the quote
	// covers: a broken chain is a forged log even when no launch register
	// is replayed against it.
	if err := VerifyMeasurementLog(ev.LaunchLog); err != nil {
		failure.Reason = err.Error()
		return failure
	}
	// The replay reads only the quoted bank, so a launch register extended
	// in another bank would pass unseen. Only a launch register the
	// verified quote selects can be contradicted: one it does not cover is
	// judged absent below, never forged.
	for _, entry := range ev.LaunchLog {
		if entry.Bank == ev.PCRBank || !slices.Contains(selected, entry.PCR) ||
			!slices.ContainsFunc(ev.LaunchPCRs, func(index uint32) bool { return int(index) == entry.PCR }) {
			continue
		}
		failure.Reason = fmt.Sprintf("launch PCR %d is logged in bank %s but quoted in bank %s", entry.PCR, entry.Bank, ev.PCRBank)
		return failure
	}
	// A launch register outside the verified selection is missing
	// evidence, not a contradiction: no signed value disagrees with the
	// log, so it is absent rather than forged.
	var unquoted, unrecorded []uint32
	for _, index := range ev.LaunchPCRs {
		if !slices.Contains(selected, int(index)) {
			unquoted = append(unquoted, index)
			continue
		}
		quoted, ok := ev.PCRs[index]
		if !ok {
			failure.Reason = fmt.Sprintf("launch PCR %d is selected by the quote but carries no value", index)
			return failure
		}
		// A register no entry records is missing evidence, not a
		// contradiction: nothing recorded disagrees with the quote, so it
		// proves no launch and is absent rather than forged.
		if !slices.ContainsFunc(ev.LaunchLog, func(e MeasurementLogEntry) bool { return e.PCR == int(index) && e.Bank == ev.PCRBank }) {
			unrecorded = append(unrecorded, index)
			continue
		}
		replayed, err := ReplayMeasurementLog(ev.LaunchLog, int(index), ev.PCRBank)
		if err != nil {
			failure.Reason = err.Error()
			return failure
		}
		if !bytes.Equal(replayed, quoted) {
			failure.Reason = fmt.Sprintf("measurement log does not reproduce quoted PCR %d", index)
			failure.PCRs = append(failure.PCRs, PCRDivergence{Index: index, Expected: [][]byte{replayed}, Quoted: quoted})
		}
	}
	if len(failure.PCRs) > 0 {
		return failure
	}
	var absent []string
	if len(ev.LaunchPCRs) == 0 {
		absent = append(absent, "the quote covers no register the launch log records")
	}
	if len(unquoted) > 0 {
		absent = append(absent, "launch PCR "+pcrList(unquoted)+" is not quoted")
	}
	if len(unrecorded) > 0 {
		absent = append(absent, "measurement log records nothing for launch PCR "+pcrList(unrecorded))
	}
	if len(absent) > 0 {
		return &HostAppraisalFailure{
			Check:   AppraisalCheckLaunchLog,
			Outcome: string(AppraisalAbsent),
			Reason:  strings.Join(absent, "; "),
		}
	}
	return nil
}

// unquotedLaunchLogCheck judges a present launch log no verified quote
// vouches for. Its sequence and hash chain need no quote, so a broken chain
// is forged; a sound log has nothing to be replayed against and is absent.
func unquotedLaunchLogCheck(log []MeasurementLogEntry) AppraisalCheck {
	if err := VerifyMeasurementLog(log); err != nil {
		return AppraisalCheck{Name: AppraisalCheckLaunchLog, Outcome: AppraisalForged, Reason: err.Error()}
	}
	return absentCheck(AppraisalCheckLaunchLog, reasonLaunchLogNoQuote)
}

// launchLogScope names the registers a passing launch-log replay proved,
// the logged registers the verified selection quoted but the caller did not
// select for replay, and the logged registers no quote vouched for, so a signed pass identifies
// exactly which launches the TPM covered. The text is bounded by the bank
// size: registers outside the bank, or in a bank no TPM holds, are named
// once, not one by one.
func launchLogScope(ev *HostEvidence, selected []int) string {
	// Coverage is tracked by bank and index: the quote signs only the
	// registers of its own bank, so an entry in another bank is unquoted
	// whatever its index.
	var logged [maxQuotedPCRs]bool
	otherBanks := map[string]*[maxQuotedPCRs]bool{}
	outside := false
	for i := range ev.LaunchLog {
		e := &ev.LaunchLog[i]
		if e.PCR < 0 || e.PCR >= maxQuotedPCRs {
			outside = true
			continue
		}
		if e.Bank == ev.PCRBank {
			logged[e.PCR] = true
			continue
		}
		// The chain covers a bank name but does not judge it: only a bank
		// a TPM can hold is named, so a caller's text never reaches the
		// signed basis.
		if _, err := pcrBankHash(e.Bank); err != nil {
			outside = true
			continue
		}
		bank := otherBanks[e.Bank]
		if bank == nil {
			bank = new([maxQuotedPCRs]bool)
			otherBanks[e.Bank] = bank
		}
		bank[e.PCR] = true
	}
	var unquoted, unreplayed []uint32
	for index, ok := range logged {
		switch {
		case !ok:
		case !slices.Contains(selected, index):
			unquoted = append(unquoted, uint32(index)) // #nosec G115 -- index < maxQuotedPCRs
		case !slices.Contains(ev.LaunchPCRs, uint32(index)): // #nosec G115 -- index < maxQuotedPCRs
			unreplayed = append(unreplayed, uint32(index)) // #nosec G115 -- index < maxQuotedPCRs
		}
	}
	scope := "replayed launch PCR " + pcrList(ev.LaunchPCRs) + " in bank " + ev.PCRBank
	if len(unreplayed) > 0 {
		scope += "; logged and quoted but not selected for replay: PCR " + pcrList(unreplayed)
	}
	if len(unquoted) > 0 {
		scope += "; logged but not quoted, unproven: PCR " + pcrList(unquoted)
	}
	for _, name := range slices.Sorted(maps.Keys(otherBanks)) {
		var indices []uint32
		for index := uint32(0); index < maxQuotedPCRs; index++ {
			if otherBanks[name][index] {
				indices = append(indices, index)
			}
		}
		scope += "; logged in bank " + name + ", not quoted, unproven: PCR " + pcrList(indices)
	}
	if outside {
		scope += "; logged registers outside the bank are unproven"
	}
	return scope
}

// launchLogFullyReplayed reports whether every register of the quote's
// verified selection that holds a launch of ev's log in ev.PCRBank is among
// the registers ev replays (ev.LaunchPCRs). Only then are the replayed
// launches reported; a launch outside the selection is unproven and is left
// to launchCoverage.
func launchLogFullyReplayed(ev *HostEvidence, selected []int) bool {
	for i := range ev.LaunchLog {
		e := &ev.LaunchLog[i]
		if e.Kind != MeasurementLogLaunch || e.Bank != ev.PCRBank || !slices.Contains(selected, e.PCR) {
			continue
		}
		if !slices.ContainsFunc(ev.LaunchPCRs, func(index uint32) bool { return int(index) == e.PCR }) {
			return false
		}
	}
	return true
}

// withLaunchRegisters replaces the registers ev read off its log with the
// Appraiser's launch registers, so the replay judges exactly the configured
// ones: one the log omits is still judged, and one only the log names is an
// ordinary register, compared with its signed value and never read as
// launches. Without configured registers ev keeps what its log names, for
// the replay of the log alone (trustedLaunchPCRs), and proves no launch.
func (a *Appraiser) withLaunchRegisters(ev *HostEvidence) *HostEvidence {
	if ev == nil || len(a.launchRegisters) == 0 {
		return ev
	}
	ev.LaunchPCRs = slices.Clone(a.launchRegisters)
	ev.launchPCRsFromLog = false
	return ev
}

// pcrList renders PCR indices as a comma-separated list.
func pcrList(indices []uint32) string {
	parts := make([]string, len(indices))
	for i, index := range indices {
		parts[i] = strconv.FormatUint(uint64(index), 10)
	}
	return strings.Join(parts, ", ")
}

// comparePCRBaseline compares proven PCR values with reference values that
// may admit several acceptable digests per register. The index sets must be
// equal (an absence when they are not: the evidence does not cover what the
// reference describes); a value no reference admits is forged.
func comparePCRBaseline(proven map[int][]byte, reference map[int][][]byte) (AppraisalCheck, []pcrDivergence) {
	return comparePCRs(proven, reference, false)
}

// comparePCRs is comparePCRBaseline. With provenFirst (a stage table's
// final values) every register both sides hold is compared before the sets
// are: a register one side lacks leaves the baseline absent, but never hides
// a value the quote proves wrong. Without it unequal sets are absent before
// any value is compared, as a register-only baseline always was.
func comparePCRs(proven map[int][]byte, reference map[int][][]byte, provenFirst bool) (AppraisalCheck, []pcrDivergence) {
	if len(reference) == 0 {
		return absentCheck(AppraisalCheckBaseline, "the reference values hold no digests in the quote's bank"), nil
	}
	provenIdx, referenceIdx := sortedPCRKeys(proven), sortedPCRKeys(reference)
	unequal := !equalInts(provenIdx, referenceIdx)
	if unequal && !provenFirst {
		return absentCheck(AppraisalCheckBaseline, "quoted PCR set "+evidence.FormatIndices(provenIdx)+
			" does not equal the reference set "+evidence.FormatIndices(referenceIdx)), uncoveredPCRs(proven, reference)
	}
	var diverged []int
	var divergences []pcrDivergence
	for _, idx := range referenceIdx {
		quoted, ok := proven[idx]
		if !ok {
			continue
		}
		if !admits(reference[idx], quoted) {
			diverged = append(diverged, idx)
			divergences = append(divergences, pcrDivergence{Index: idx, Expected: reference[idx], Quoted: quoted})
		}
	}
	if len(diverged) > 0 {
		return AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalForged,
			Reason: "PCR " + evidence.FormatIndices(diverged) + " diverges from the signed reference values"}, divergences
	}
	if unequal {
		return absentCheck(AppraisalCheckBaseline, "quoted PCR set "+evidence.FormatIndices(provenIdx)+
			" does not equal the reference set "+evidence.FormatIndices(referenceIdx)), uncoveredPCRs(proven, reference)
	}
	return AppraisalCheck{Name: AppraisalCheckBaseline, Outcome: AppraisalPass}, nil
}

// reasonLaunchLogNoQuote is the launch-log check's reason when no quote
// verified: its registers vouch for nothing the log could be replayed to.
const reasonLaunchLogNoQuote = "not evaluated: no verified quote"

// reasonNothingToCompare is the baseline's reason when the signed reference
// values and the quote cover only register 10 and the IMA list judges it.
const reasonNothingToCompare = "nothing to compare: the signed reference values and the quote cover only register 10, which the IMA list judges"

// judgedRegisters names the registers a check of their own judges, so no
// fixed value of them is compared with the signed reference values: the
// launch registers the launch log replays from reset (launch), and register
// 10 when the IMA list replayed to the verified quote's value of it (ima).
// The register changes with every file the kernel reads, so no fixed value
// of it exists.
type judgedRegisters struct {
	launch map[int]bool
	ima    bool
	// imaList is set when the request carries an IMA list, judged or
	// not: register 10 then holds the kernel's runtime extensions, which
	// the firmware event log never records, so the firmware log's replay
	// leaves it out (eventLogExcluded). Whether its signed value is still
	// compared in the baseline is ima's decision alone.
	imaList bool
	// imaAtReset is set when the quote carries register 10 at its reset
	// value: no runtime extension reached it, so the firmware log's replay
	// still judges it and a firmware log that records an extension there
	// is a contradiction a list never hides (#3395).
	imaAtReset bool
}

// atResetValue reports whether value is a register's reset value: present
// and all zero.
func atResetValue(value []byte) bool {
	if len(value) == 0 {
		return false
	}
	for _, b := range value {
		if b != 0 {
			return false
		}
	}
	return true
}

// has reports whether register idx is judged by a check of its own.
func (j judgedRegisters) has(idx int) bool {
	return j.launch[idx] || (j.ima && idx == evidence.IMAPCR)
}

// any reports whether any register is.
func (j judgedRegisters) any() bool {
	return len(j.launch) > 0 || j.ima
}

// eventLogExcluded returns the registers the firmware event log does not
// replay: the host's launch registers, and register 10 when the request
// carries an IMA list and the quote does not show it at its reset value,
// whether or not the list is judged (the firmware log
// does not record the register's runtime extensions, so its replay of an
// extended register 10 would differ from the quote even for a genuine
// log). A register 10 the quote shows at its reset value is never left
// out, a launch register included: nothing extended it, so a firmware log
// that records an extension of it is a contradiction the replay finds.
func (j judgedRegisters) eventLogExcluded(launchPCRs []uint32) []uint32 {
	out := slices.Clone(launchPCRs)
	if j.imaAtReset {
		return slices.DeleteFunc(out, func(idx uint32) bool { return idx == evidence.IMAPCR })
	}
	if j.ima || j.imaList {
		out = append(out, evidence.IMAPCR)
	}
	return out
}

// imaUnjudged reports whether the firmware log's replay leaves register 10
// out only because the request carries an IMA list that was not judged:
// the quote shows it extended, no launch log replays it, and no list
// replay established its history.
func (j judgedRegisters) imaUnjudged(launchPCRs []uint32) bool {
	return j.imaList && !j.ima && !j.imaAtReset && !slices.Contains(launchPCRs, evidence.IMAPCR)
}

// pcrDivergence is one PCR whose proven value the reference values do not
// admit: a divergent value, or an index only one side covers.
type pcrDivergence struct {
	Index    int
	Expected [][]byte
	Quoted   []byte
}

// uncoveredPCRs lists, ascending, the indices that only one of proven and
// reference covers.
func uncoveredPCRs(proven map[int][]byte, reference map[int][][]byte) []pcrDivergence {
	var out []pcrDivergence
	for _, idx := range sortedPCRKeys(proven) {
		if _, ok := reference[idx]; !ok {
			out = append(out, pcrDivergence{Index: idx, Quoted: proven[idx]})
		}
	}
	for _, idx := range sortedPCRKeys(reference) {
		if _, ok := proven[idx]; !ok {
			out = append(out, pcrDivergence{Index: idx, Expected: reference[idx]})
		}
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Index < out[j].Index })
	return out
}

// admits reports whether any acceptable digest equals value, in constant time
// per comparison.
func admits(acceptable [][]byte, value []byte) bool {
	for _, digest := range acceptable {
		if len(digest) == len(value) && subtle.ConstantTimeCompare(digest, value) == 1 {
			return true
		}
	}
	return false
}

func sortedPCRKeys[V any](m map[int]V) []int {
	keys := make([]int, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Ints(keys)
	return keys
}

func equalInts(a, b []int) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

// evidenceCheck maps a go-xkms evidence result onto a check outcome. A
// failure that is not classified absent is treated as forged: present
// evidence that did not verify fails closed.
func evidenceCheck(name string, err error) AppraisalCheck {
	if err == nil {
		return AppraisalCheck{Name: name, Outcome: AppraisalPass}
	}
	if errors.Is(err, evidence.ErrAbsent) {
		return AppraisalCheck{Name: name, Outcome: AppraisalAbsent, Reason: err.Error()}
	}
	return AppraisalCheck{Name: name, Outcome: AppraisalForged, Reason: err.Error()}
}

func absentCheck(name, reason string) AppraisalCheck {
	return AppraisalCheck{Name: name, Outcome: AppraisalAbsent, Reason: reason}
}

// parseCertificatePEM parses one PEM (or DER) certificate.
func parseCertificatePEM(data []byte) (*x509.Certificate, error) {
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	}
	return x509.ParseCertificate(der)
}

// parsePublicKeyPEM parses one PEM (or DER) PKIX public key.
func parsePublicKeyPEM(data []byte) (crypto.PublicKey, error) {
	der := data
	if block, _ := pem.Decode(data); block != nil {
		der = block.Bytes
	}
	return x509.ParsePKIXPublicKey(der)
}

// refusedRequest returns why no result is made for req: its reference-values
// name is unusable, or the format registry holds no format of the class
// PlatformClassTPM with a verifier. A TPM log format has none and carries no
// quote. The second is a *format.Error that names the class, since a quote
// request names no format. Without a format registry the shipped formats judge
// the quote.
func (a *Appraiser) refusedRequest(req *AppraiseQuoteRequest) error {
	if req.ReferenceValues != "" {
		if err := ValidateName(req.ReferenceValues); err != nil {
			return err
		}
	}
	if a.formats == nil || slices.ContainsFunc(a.formats.Names(), func(name format.Name) bool {
		entry, err := a.formats.Lookup(name)
		return err == nil && entry.Class == PlatformClassTPM && entry.Verifier != nil
	}) {
		return nil
	}
	return &format.Error{
		Format: PlatformClassTPM, Err: format.ErrUnknownFormat,
		Detail: "no evidence format of this platform class is registered, so its quotes are not appraised",
	}
}
