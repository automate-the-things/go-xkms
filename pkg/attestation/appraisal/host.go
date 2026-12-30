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
	"context"
	"crypto"
	"crypto/x509"
	"encoding/pem"
	"slices"
	"strconv"
	"strings"

	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// HostEvidence is bound host TPM evidence: a quote, the PCR values bound to
// it and the certificate of the attestation key that signed it.
type HostEvidence struct {
	// ReferenceValues names the stored reference values to compare against.
	ReferenceValues string

	// AKCertificate is the certificate of the attestation key that signed
	// Quoted.
	AKCertificate *x509.Certificate

	// AKIntermediates are the CA certificates between AKCertificate and the
	// endorsed AK root, issuer first, without the leaf. Optional: an AK the
	// endorsed root issued directly needs none.
	AKIntermediates []*x509.Certificate

	// EKCertificate is the endorsement key certificate of the host's TPM
	// and EKIntermediates the CA certificates delivered with it, issuer
	// first, without the leaf. Optional: as AppraiseQuoteRequest's
	// EKCertificatePEM, the appraisal ties it to AKCertificate and reads the
	// stored result's root class from the two certificates only, so a host
	// with a manufacturer-issued EK can store an affirming hardware layer.
	EKCertificate   *x509.Certificate
	EKIntermediates []*x509.Certificate

	// Nonce is the qualifying data the quote is bound to.
	Nonce []byte

	// Quoted is the raw TPMS_ATTEST structure produced by the TPM.
	Quoted []byte

	// Signature is the attestation key's signature over Quoted.
	Signature []byte

	// PCRs are the quoted PCR values keyed by index, already bound to Quoted.
	PCRs map[uint32][]byte

	// EventLog is the raw TCG measurement log, when the host exposes one.
	EventLog []byte

	// LaunchPCRs are quoted registers a container runtime extends at
	// container launch, not the boot chain. The boot event log does not
	// record them, so its replay leaves them out; the reference values judge
	// them.
	LaunchPCRs []uint32

	// PCRBank names the bank PCRs were quoted in ("sha256", ...).
	PCRBank string

	// LaunchLog is the node measurement log of a measured launch. When it
	// is non-nil the Verifier replays it (ReplayMeasurementLog) for every
	// LaunchPCRs register in PCRBank and refuses evidence whose quoted
	// value the log does not reproduce. Nil below the measured tier.
	LaunchLog []MeasurementLogEntry

	// launchPCRsFromLog is set when LaunchPCRs were read off the submitted
	// launch log, not named by a trusted caller or the Appraiser. They steer
	// that log's replay alone, not the boot replay or the baseline, and the
	// log proves no launches: a launch register it omits is not examined.
	launchPCRsFromLog bool

	// launchLogSubmitted is set when the evidence was built from a request's
	// submitted launch log (AppraiseQuote). A launch register left out of
	// the boot replay without being configured is then reported hidden; one
	// the log alone names stays in that replay, so it is not hidden. A
	// trusted caller's LaunchPCRs (AppraiseHost, AppraiseContainer) hide
	// nothing.
	launchLogSubmitted bool
}

// HostAppraisal is the Verifier's verdict on a HostEvidence.
type HostAppraisal struct {
	// Verified is true only when every check passed.
	Verified bool

	// CryptographicFailure is true when a check found evidence that was
	// present and wrong, as opposed to evidence that was missing.
	CryptographicFailure bool

	// Failures lists the checks that did not pass, in evaluation order.
	Failures []HostAppraisalFailure

	// ResultID identifies the attestation result of the appraisal, kept
	// under it when the Appraiser has a results store.
	ResultID string

	// LaunchEntries and PolicyExceptions are the result's: the launches
	// a replayed launch log proves, and those admitted by an exception.
	LaunchEntries    []LaunchEntry
	PolicyExceptions []PolicyException

	// LaunchCoverage is the result's: how much launch history the log
	// proves (AttestationResult.LaunchCoverage).
	LaunchCoverage string
}

// HostAppraisalFailure is one appraisal check that did not pass.
type HostAppraisalFailure struct {
	// Check names the check, for example "baseline".
	Check string

	// Outcome is "forged" or "absent".
	Outcome string

	// Reason says why the check did not pass.
	Reason string

	// PCRs lists the registers whose quoted value the reference values do
	// not admit. Empty for checks that are not about PCR values.
	PCRs []PCRDivergence
}

// PCRDivergence is one PCR whose quoted value the reference values do not
// admit. PCR values are public measurements, so carrying them is safe.
type PCRDivergence struct {
	// Index is the PCR index.
	Index uint32

	// Expected are the digests the reference values admit for Index. Empty
	// when the reference values do not cover Index.
	Expected [][]byte

	// Quoted is the quoted digest. Empty when the quote does not cover
	// Index.
	Quoted []byte
}

// ReferencePCRs returns the PCR indices the tenant's named reference values
// cover in bank, the hash of the PCR bank the host quotes, ascending. A host
// quotes exactly these registers. The signed CoRIM is verified again, as
// appraisal does, so the registers come from values a reference signer still
// endorses. Digests in other banks are not counted: the baseline compares in
// the quoted bank only, so reference values that cover no register in bank
// are a *ReferenceBankUncoveredError.
func (a *Appraiser) ReferencePCRs(ctx context.Context, tenant, name string, bank crypto.Hash) ([]uint32, error) {
	record, err := a.store.GetReferenceValues(ctx, tenant, name)
	if err != nil {
		return nil, err
	}
	manifest, err := a.verifyReferenceValues(ctx, tenant, record.Repository, record.SignedCoRIM)
	if err != nil {
		return nil, err
	}
	var digests map[int][][]byte
	if slices.Contains(referenceBanks, bank) {
		digests, err = manifest.PCRDigests(bank)
		if err != nil {
			return nil, &ReferenceValuesRejectedError{Reason: err.Error(), Cause: err}
		}
	}
	if len(digests) == 0 {
		return nil, &ReferenceBankUncoveredError{ReferenceValues: name, Bank: bank}
	}
	pcrs := make([]uint32, 0, len(digests))
	for idx := range digests {
		pcrs = append(pcrs, uint32(idx)) // #nosec G115 -- PCRDigests bounds idx to 0..23
	}
	slices.Sort(pcrs)
	return pcrs, nil
}

// virtualAKCheck is the ak-certificate check of evidence quoted with the
// attestation key of a virtual TPM and no proof of the TPM's host.
func virtualAKCheck() AppraisalCheck {
	return absentCheck(AppraisalCheckAKCertificate, "the attestation key is a virtual TPM's: its quote alone does not prove the host the TPM is on")
}

// AppraiseHost appraises host evidence against the tenant's reference values
// it names, as AppraiseQuote does, and reports every check that did not pass,
// with the divergent PCRs on the baseline. A returned error means the
// appraisal could not run; evidence that fails is reported in the
// HostAppraisal.
//
// The host quotes with its platform's own TPM. The attestation key of a
// virtual TPM, by its certificate or by the EK certificate it names, does not
// pass the ak-certificate check: a virtual TPM is appraised together with the
// quote that binds it to its host, which HostEvidence does not carry.
func (a *Appraiser) AppraiseHost(ctx context.Context, tenant string, ev *HostEvidence) (*HostAppraisal, error) {
	if ev == nil {
		return nil, ErrNilRequest
	}
	// The empty tenant is the system tenant, as in AppraiseQuote.
	tenant = scope.TenantName(tenant)
	req := &AppraiseQuoteRequest{
		Quote:           ev.Quoted,
		Signature:       ev.Signature,
		Nonce:           ev.Nonce,
		PCRs:            ev.PCRs,
		EventLog:        ev.EventLog,
		ReferenceValues: ev.ReferenceValues,
		// boundVirtualTPM stays unset: the key has to be the platform TPM's.
	}
	chainPEM, err := akChainPEM(ev.AKCertificate, ev.AKIntermediates)
	if err != nil {
		return nil, err
	}
	req.AKCertificatePEM = chainPEM
	if ev.EKCertificate != nil {
		req.EKCertificatePEM = ekChainPEM(ev.EKCertificate, ev.EKIntermediates)
	}
	req.PCRBank, req.LaunchLog = ev.PCRBank, ev.LaunchLog
	result, divergences, launchDivergences, latest, err := a.appraiseQuote(ctx, tenant, req, ev)
	if err != nil {
		return nil, err
	}
	if err := a.finish(ctx, tenant, result, latest); err != nil {
		return nil, err
	}

	appraisal := &HostAppraisal{
		Verified:             result.Verified,
		CryptographicFailure: result.CryptographicFailure,
		ResultID:             result.ID,
		LaunchEntries:        result.LaunchEntries,
		PolicyExceptions:     result.PolicyExceptions,
		LaunchCoverage:       result.LaunchCoverage,
	}
	for _, check := range result.Checks {
		if check.Outcome != AppraisalForged && check.Outcome != AppraisalAbsent {
			continue
		}
		failure := HostAppraisalFailure{
			Check:   check.Name,
			Outcome: string(check.Outcome),
			Reason:  check.Reason,
		}
		if check.Name == AppraisalCheckBaseline {
			for _, d := range divergences {
				failure.PCRs = append(failure.PCRs, PCRDivergence{
					Index:    uint32(d.Index), // #nosec G115 -- PCR indices are 0..23
					Expected: d.Expected,
					Quoted:   d.Quoted,
				})
			}
		}
		if check.Name == AppraisalCheckLaunchLog {
			failure.PCRs = append(failure.PCRs, launchDivergences...)
		}
		appraisal.Failures = append(appraisal.Failures, failure)
	}
	return appraisal, nil
}

// akChainPEM encodes the attestation key certificate, then each intermediate,
// as the leaf-first PEM chain AppraiseQuoteRequest.AKCertificatePEM carries.
// Without a leaf there is nothing to chain, and the AK certificate check
// reports the certificate absent.
func akChainPEM(leaf *x509.Certificate, intermediates []*x509.Certificate) ([]byte, error) {
	for i, cert := range intermediates {
		if cert == nil {
			return nil, &AKIntermediateError{Index: i}
		}
	}
	if leaf == nil {
		return nil, nil
	}
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	for _, cert := range intermediates {
		chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return chainPEM, nil
}

// ekChainPEM encodes the EK certificate leaf and then its intermediates as
// PEM; a nil intermediate is left out, so it simply builds no path.
func ekChainPEM(leaf *x509.Certificate, intermediates []*x509.Certificate) []byte {
	chainPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	for _, cert := range intermediates {
		if cert != nil {
			chainPEM = append(chainPEM, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
		}
	}
	return chainPEM
}

// ReferenceBankUncoveredError indicates the named reference values hold no
// PCR digest in the bank the host quotes, so there is nothing to quote or
// appraise. Digests in other banks never stand in for the quoted one.
type ReferenceBankUncoveredError struct {
	ReferenceValues string
	Bank            crypto.Hash
}

// Error implements the error interface.
func (e *ReferenceBankUncoveredError) Error() string {
	return ErrReferenceBankUncovered.Error() + ": reference values " + e.ReferenceValues +
		" cover no PCR in the " + e.Bank.String() + " bank"
}

// Unwrap returns the sentinel error for errors.Is support.
func (e *ReferenceBankUncoveredError) Unwrap() error {
	return ErrReferenceBankUncovered
}

// HostAppraisalError indicates the Verifier did not verify a host's
// evidence against the named reference values. It carries the failing
// checks, never secret material. It unwraps to ErrHostNotVerified and, when
// a quoted PCR diverges from the reference values, to ErrPCRMismatch.
type HostAppraisalError struct {
	Image                string
	ReferenceValues      string
	CryptographicFailure bool
	Failures             []HostAppraisalFailure
}

// Error implements the error interface.
func (e *HostAppraisalError) Error() string {
	var b strings.Builder
	b.WriteString(ErrHostNotVerified.Error())
	b.WriteString(": ")
	b.WriteString(e.Image)
	b.WriteString(" against reference values ")
	b.WriteString(e.ReferenceValues)
	for _, failure := range e.Failures {
		b.WriteString("; ")
		b.WriteString(failure.Check)
		b.WriteString(" ")
		b.WriteString(failure.Outcome)
		if failure.Reason != "" {
			b.WriteString(": ")
			b.WriteString(failure.Reason)
		}
		for _, pcr := range failure.PCRs {
			b.WriteString("; PCR ")
			b.WriteString(strconv.FormatUint(uint64(pcr.Index), 10))
			b.WriteString(" expected ")
			b.WriteString(hexDigests(pcr.Expected))
			b.WriteString(" but quoted ")
			b.WriteString(hexOrAbsent(pcr.Quoted))
		}
	}
	return b.String()
}

// Unwrap returns the sentinels for errors.Is support.
func (e *HostAppraisalError) Unwrap() []error {
	for _, failure := range e.Failures {
		if len(failure.PCRs) > 0 {
			return []error{ErrHostNotVerified, ErrPCRMismatch}
		}
	}
	return []error{ErrHostNotVerified}
}

// hexDigests renders a set of admissible digests.
func hexDigests(digests [][]byte) string {
	if len(digests) == 0 {
		return hexOrAbsent(nil)
	}
	parts := make([]string, 0, len(digests))
	for _, digest := range digests {
		parts = append(parts, hexOrAbsent(digest))
	}
	return strings.Join(parts, "|")
}

// AppraiseBoundVirtualQuote is AppraiseQuote for a caller that has checked, for
// this evidence, the host of the virtual TPM and the host's quote that binds
// the virtual TPM's attestation key: it accepts the key of a virtual TPM, which
// AppraiseQuote refuses. A Verified result covers the quote of the VM only, so
// it is no answer to a request that carries no binding quote.
func (a *Appraiser) AppraiseBoundVirtualQuote(ctx context.Context, tenant string, req *AppraiseQuoteRequest) (*AttestationResult, error) {
	if req == nil {
		return nil, ErrNilRequest
	}
	bound := *req
	bound.boundVirtualTPM = true
	return a.AppraiseQuote(ctx, tenant, &bound)
}
