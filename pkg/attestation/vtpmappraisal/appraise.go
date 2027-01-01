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

// Package vtpmappraisal appraises the virtual TPM layer of a virtual
// machine (SPEC row virtual-tpm-appraisal). It decides trust only from
// certificates, quotes and stored records: a VM quote by a vTPM counts only
// when the host's stored attestation result affirms, the vTPM's EK
// certificate names that host's EK, and the host's TPM quotes the vTPM's
// attestation key in a binding quote. The result is never above the host's.
//
// The appraisal order:
//
//  1. the stored result of exactly the host AK certificate: verified, its
//     AK, quote, event-log and boot checks passed, affirming, not older than the
//     limit; the host AK certificate chains now to the tenant's AK
//     anchors; the host EK certificate chains to the tenant's EK anchors, is
//     not a virtual TPM's, and is the host AK's;
//  2. the vTPM EK certificate: issued under the endorsement intermediate,
//     with the virtual TPM policy, its subject naming the host EK;
//  3. the vTPM AK certificate: chained to the tenant's AK anchors, with the
//     virtual TPM policy, the vTPM EK's;
//  4. the binding quote: signed by the host AK with qualifying data
//     keyrelease.VTPMQuoteQualifyingData, in the quoted bank, of the one
//     binding digest keyrelease.VTPMBindingDigest over the call's
//     parameters, the nonce and the vTPM attestation key, on the TPM boot
//     and restart of the stored result and not before it;
//  5. the VM quote, appraised with the VM's logs, each of which must replay
//     when present, against the VM's signed reference values, and the vTPM
//     state generation of the VM on that host for that tenant;
//  6. the result: root class virtual, boundary hypervisor, host class none,
//     signed by the Issuer as the vm layer of the VM quote's appraisal,
//     its basis naming the host's appraisal, never above the host's result
//     nor above what the layers of the VM quote's appraisal claim for the
//     executables and the configuration.
//
// The first step that fails refuses the appraisal with its typed error.
package vtpmappraisal

import (
	"context"
	"crypto"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/internal/withdrawals"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/keyrelease"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// DefaultMaxHostResultAge is the oldest stored host result an Appraiser
// accepts when it sets no limit of its own.
const DefaultMaxHostResultAge = 10 * time.Minute

// Quote is a TPM2_Quote: the TPMS_ATTEST, the signature over it and the
// values of the quoted registers.
type Quote struct {
	Attest    []byte         `json:"attest"`
	Signature []byte         `json:"signature"`
	PCRs      map[int][]byte `json:"pcrs"`
}

// VMRef names a VM as its verified vTPM EK certificate does. A VM ID is a
// name within its host (ca.VTPMEKRequest), so two hosts may each run a VM
// of the same ID: the host EK digest and the tenant are part of the name.
type VMRef struct {
	// Tenant is the appraised tenant (the system tenant's name for the
	// empty tenant).
	Tenant string
	// HostEKDigest is the digest of the verified host EK that the vTPM EK
	// certificate's subject names (evidence.HostEKDigest).
	HostEKDigest [sha256.Size]byte
	// VMID is the VM's ID within that host.
	VMID string
}

// GenerationSource returns the vTPM state generation the vTPM manager
// recorded for a VM at its last start; found is false when it has none.
// A source answers for exactly vm: a VM of the same ID on another host or
// of another tenant is another VM.
type GenerationSource interface {
	Generation(ctx context.Context, vm VMRef) (generation uint64, found bool, err error)
}

// Evidence is what a vTPM appraisal judges: certificates and quotes only.
type Evidence struct {
	// Tenant is the caller's tenant: the host result is read from its
	// records and the VM quote appraised against its reference values.
	Tenant string
	// HostAKCertificate is the host's attestation key certificate; the
	// stored result of exactly this certificate is the host's.
	HostAKCertificate *x509.Certificate
	// HostAKChain is the intermediates delivered with it: the host AK path
	// is verified again on every appraisal, so a withdrawal after the
	// host's appraisal takes effect at once.
	HostAKChain []*x509.Certificate
	// HostEKCertificate is the host's EK certificate and HostEKChain the
	// intermediates delivered with it.
	HostEKCertificate *x509.Certificate
	HostEKChain       []*x509.Certificate
	// Binding is the host's quote binding the vTPM attestation key.
	Binding *Quote
	// VTPMEKCertificate and VTPMAKCertificate are the vTPM's EK and AK
	// certificates, each with the intermediates delivered with it.
	VTPMEKCertificate *x509.Certificate
	VTPMEKChain       []*x509.Certificate
	VTPMAKCertificate *x509.Certificate
	VTPMAKChain       []*x509.Certificate
	// Quote is the vTPM's quote of the VM.
	Quote *Quote
	// EventLog, MeasurementLog, PCRBank and IMALog are the VM's logs,
	// judged with Quote as appraisal.AppraiseQuoteRequest judges a physical
	// machine's: the boot event log, the measurement log (its LaunchLog)
	// with the bank it is read in, and the kernel's IMA measurement list.
	// Each is optional, and one that is present must replay to the quoted
	// registers. A present but empty MeasurementLog or IMALog is evidence,
	// not an absent log.
	EventLog       []byte
	MeasurementLog []appraisal.MeasurementLogEntry
	PCRBank        string
	IMALog         []byte
	// Nonce is the verifier's fresh nonce and Params the call's algorithm
	// parameters (the binding hash name and the suite offer) the binding
	// digest covers.
	Nonce  []byte
	Params keyrelease.Params
	// ReferenceValues names the tenant's signed reference values for the
	// VM.
	ReferenceValues string
}

// Result is the vTPM layer's attestation result.
type Result struct {
	Tenant      string              `json:"tenant"`
	AppraisedAt time.Time           `json:"appraised-at"`
	VMID        string              `json:"vm.id"`
	Status      results.Tier        `json:"status"`
	TrustVector results.TrustVector `json:"trust-vector"`
	RootClass   claims.RootClass    `json:"root.class"`
	Boundary    string              `json:"vtpm.boundary"`
	HostClass   string              `json:"host.class"`
	// HostResult is the stored host result's tier, HostSubject the
	// subject it is stored under and HostAppraisedAt when it was made.
	HostResult      results.Tier `json:"host.result"`
	HostSubject     string       `json:"host.subject"`
	HostAppraisedAt time.Time    `json:"host.appraised-at"`
	Generation      uint64       `json:"vtpm.generation"`
	// AppraisalID is the appraisal identifier, the VM quote's: the
	// identifier a key release and its audit record name, from which
	// Results.GetLayer reads back the signed vm layer.
	AppraisalID string `json:"appraisal-id"`
	// ID is the signed vm layer result's jti, <appraisal identifier>.vm;
	// Token is that result as a compact JWS.
	ID    string `json:"jti"`
	Token string `json:"token"`
	// TrustRootLists is the positions of the trust-root lists the host
	// checks and the VM quote were judged by, the positions the kept vm
	// layer reports (docs/SPEC.md trust-root-list-sync).
	TrustRootLists []truststore.RootListPosition `json:"trust-root-lists,omitempty"`

	// What the appraisal judged and an in-process key release needs. None
	// of it is part of the result's JSON.

	// BindingDigest is keyrelease.VTPMBindingDigest as step 4 computed it
	// and the host's binding quote proved it.
	BindingDigest []byte `json:"-"`
	// VTPMAttestationKey is the public key of the vTPM's verified AK
	// certificate.
	VTPMAttestationKey crypto.PublicKey `json:"-"`
	// HostResultID and HostRootClass are the identifier and the root class
	// of the stored host result.
	HostResultID  string           `json:"-"`
	HostRootClass claims.RootClass `json:"-"`
}

// Appraiser appraises vTPM evidence.
type Appraiser struct {
	// Results are the stored attestation results the host result is read
	// from.
	Results *appraisal.Results
	// Quotes appraises the VM quote; the tenant's ek-root and ak-root
	// endorsements it keeps are the EK and AK anchors. It needs a results
	// store (appraisal.WithResults), which keeps the VM quote's appraisal
	// with its log entries under Result.AppraisalID.
	Quotes *appraisal.Appraiser
	// EndorsementIntermediate is the only issuer of a vTPM EK certificate.
	EndorsementIntermediate *x509.Certificate
	// Issuer signs the vm layer result.
	Issuer *results.Issuer
	// Generations gives the vTPM state generation of a VM.
	Generations GenerationSource
	// MaxHostResultAge is the oldest stored host result accepted;
	// DefaultMaxHostResultAge when zero.
	MaxHostResultAge time.Duration
	// Now is the clock; time.Now when nil.
	Now func() time.Time
}

func (a *Appraiser) now() time.Time {
	if a == nil || a.Now == nil {
		return time.Now()
	}
	return a.Now()
}

// Appraise runs the appraisal order on ev and returns the vTPM result, or
// the typed error of the first step that fails. Every step reads and keeps
// under ev's tenant normalised once (the empty tenant is the system
// tenant); ev itself is not changed.
func (a *Appraiser) Appraise(ctx context.Context, ev *Evidence) (*Result, error) {
	if a == nil || a.Results == nil || a.Quotes == nil || a.EndorsementIntermediate == nil || a.Issuer == nil {
		return nil, ErrAppraiserConfig
	}
	// The result names the VM quote's appraisal, whose log entries a reader
	// finds under that identifier: it is kept before it is named.
	if a.Quotes.Results() == nil {
		return nil, fmt.Errorf("%w: the quote appraiser has no results store", ErrAppraiserConfig)
	}
	if ev == nil || ev.HostAKCertificate == nil {
		return nil, ErrHostResultMissing
	}
	now := a.now()
	// The empty tenant is the system tenant, as on the stored host result.
	// Every step below reads the one normalised tenant.
	normalised := *ev
	normalised.Tenant = scope.TenantName(ev.Tenant)
	ev = &normalised
	tenant := ev.Tenant

	// 1. The stored result of exactly the host AK certificate, and the
	// host EK behind that AK.
	record, err := a.hostResult(ctx, ev, now)
	if err != nil {
		return nil, err
	}
	// The host's own tier comes before anything of the VM's: a host
	// result that does not affirm refuses the appraisal here, so no vm
	// layer is signed or stored on it.
	hostTier, err := a.hostTier(tenant, &record.Result)
	if err != nil {
		return nil, err
	}
	if hostTier != results.TierAffirming {
		return nil, fmt.Errorf("%w: the stored host result is %s", ErrHostNotAffirming, hostTier)
	}
	// The platform trust-root store's withdrawals, read afresh for this
	// appraisal, apply to every certificate the steps below trust: an
	// anchor, the endorsement intermediate or a delivered intermediate it
	// holds in quarantine or has removed establishes nothing. The VM
	// quote of step 5 is judged by this same read, and its appraisal
	// reports the list positions it was taken with.
	snap, err := withdrawals.PlatformRoots(ctx, a.Quotes)
	if err != nil {
		return nil, fmt.Errorf("%w: read the platform trust-root withdrawals: %v", ErrAppraiserConfig, err)
	}
	withdrawn := snap.Withdrawn
	positions, _ := snap.Positions.([]truststore.RootListPosition)
	ctx = withdrawals.WithSnapshot(ctx, snap)
	ekRoots, err := a.anchors(ctx, tenant, appraisal.EndorsementEKRoot, withdrawn)
	if err != nil {
		return nil, err
	}
	// The tenant's current revocation decision, read afresh as the root
	// class reads it: a host EK a revoked tenant endorsement intermediate
	// issued is refused, whatever root the tenant endorses above it.
	revoked, err := withdrawals.RevokedTenantEndorsementIntermediates(ctx, a.Quotes, tenant)
	if err != nil {
		return nil, fmt.Errorf("%w: read the tenant's revoked endorsement intermediates: %v", ErrAppraiserConfig, err)
	}
	if err := checkHostEK(ev, ekRoots, revoked, withdrawn, now); err != nil {
		return nil, err
	}
	// The host AK path, verified again now rather than taken from the
	// stored host result: an AK authority withdrawn after the host's
	// appraisal anchors no binding quote (SPEC trust-roots). It completes
	// step 1, before any certificate of the guest is read.
	akRoots, err := a.anchors(ctx, tenant, appraisal.EndorsementAKRoot, withdrawn)
	if err != nil {
		return nil, err
	}
	if err := checkHostAK(ev, akRoots, withdrawn, now); err != nil {
		return nil, err
	}

	// 2. The vTPM EK certificate.
	vmID, hostEKDigest, err := a.checkVTPMEK(ev, ekRoots, withdrawn, now)
	if err != nil {
		return nil, err
	}

	// 3. The vTPM AK certificate, over its delivered chain without nil or
	// withdrawn entries; step 5 reads the same chain.
	vtpmAKChain := withoutWithdrawn(ev.VTPMAKChain, withdrawn)
	vtpmAK, err := checkVTPMAK(ev, vtpmAKChain, akRoots, now)
	if err != nil {
		return nil, err
	}

	// 4. The binding quote under the host AK certificate's key.
	bindingDigest, err := checkBinding(ev, vtpmAK, record.QuoteClock)
	if err != nil {
		return nil, err
	}

	// 5. The VM quote against the named reference values, then the
	// generation.
	appraisalID, guest, err := a.appraiseVMQuote(ctx, ev, vtpmAKChain)
	if err != nil {
		return nil, err
	}
	if a.Generations == nil {
		return nil, ErrGenerationSourceMissing
	}
	generation, found, err := a.Generations.Generation(ctx, VMRef{Tenant: tenant, HostEKDigest: hostEKDigest, VMID: vmID})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrGenerationUnknown, err)
	}
	if !found || generation == 0 {
		return nil, ErrGenerationUnknown
	}

	// 6. The result, never above the host's: the issuer gives the
	// vector's hardware claim the host's tier and the status the worst
	// claim. Steps 2 to 4 affirm the instance identity; the executables and
	// the configuration are what the layers of step 5's appraisal claim.
	signed, token, err := a.Issuer.IssueVM(tenant, appraisalID, results.Result{
		AppraisedAt: now,
		TrustVector: results.TrustVector{
			InstanceIdentity: results.ValueAffirming,
			Executables:      guest.Executables,
			Configuration:    guest.Configuration,
		},
		Basis:          results.Basis{ReferenceValues: ev.ReferenceValues, HostAppraisal: record.Result.ID},
		RootClass:      claims.RootVirtual,
		VTPMBoundary:   claims.BoundaryHypervisor,
		VTPMGeneration: generation,
		HostClass:      claims.HostClassNone,
		HostResult:     hostTier,
	})
	if err != nil {
		return nil, fmt.Errorf("vtpm appraisal: sign the vm result: %w", err)
	}
	// The signed vm layer is kept under its own identifier, as the
	// Appraiser keeps a quote appraisal, so an audit record or a key
	// release that names it reads back the exact result. A result that
	// cannot be kept is not returned.
	if err := a.Results.Keep(ctx, tenant, &appraisal.AttestationResult{
		ID:              signed.ID,
		FormatVersion:   appraisal.ResultFormatVersion,
		PlatformClass:   appraisal.PlatformClassTPM,
		RootClass:       signed.RootClass,
		Verified:        true,
		ReferenceValues: ev.ReferenceValues,
		AppraisedAt:     now,
		Results:         []string{token},
		// The positions of the lists the host checks and the VM quote
		// were judged by (docs/SPEC.md trust-root-list-sync).
		TrustRootLists: positions,
	}); err != nil {
		return nil, fmt.Errorf("vtpm appraisal: keep the vm result: %w", err)
	}
	return &Result{
		Tenant:          tenant,
		AppraisedAt:     now,
		VMID:            vmID,
		Status:          worse(signed.Status, hostTier),
		TrustVector:     signed.TrustVector,
		RootClass:       signed.RootClass,
		Boundary:        signed.VTPMBoundary,
		HostClass:       signed.HostClass,
		HostResult:      signed.HostResult,
		HostSubject:     record.Subject,
		HostAppraisedAt: record.Result.AppraisedAt,
		Generation:      signed.VTPMGeneration,
		AppraisalID:     appraisalID,
		ID:              signed.ID,
		Token:           token,
		TrustRootLists:  positions,

		BindingDigest:      bindingDigest,
		VTPMAttestationKey: vtpmAK,
		HostResultID:       record.Result.ID,
		HostRootClass:      record.Result.RootClass,
	}, nil
}

// permanentIdentifier reads the permanent identifier an AK certificate
// carries in its subjectAltName.
// permanentIdentifier reads the permanent identifier an AK certificate
// carries in its subjectAltName: exactly one, with a value.
func permanentIdentifier(cert *x509.Certificate) (string, error) {
	others, err := ca.ParseOtherNames(cert.Extensions)
	if err != nil {
		return "", fmt.Errorf("decode the subjectAltName: %w", err)
	}
	id := ""
	for _, other := range others {
		if !other.TypeID.Equal(ca.OIDPermanentIdentifier) {
			continue
		}
		if id != "" {
			return "", errors.New("more than one permanentIdentifier")
		}
		parsed, err := ca.ParsePermanentIdentifierExtension(other.Value)
		if err != nil {
			return "", fmt.Errorf("decode the permanentIdentifier: %w", err)
		}
		if parsed.IdentifierValue == "" {
			return "", errors.New("permanentIdentifier without a value")
		}
		if !parsed.Assigner.Equal(ca.OIDTCGOnEKPermIdSha256) {
			return "", errors.New("permanentIdentifier not assigned by tcg-on-ekPermIdSha256")
		}
		id = parsed.IdentifierValue
	}
	if id == "" {
		return "", errors.New("no permanentIdentifier")
	}
	return id, nil
}

// pemChain encodes leaf and then chain as PEM.
// pemChain encodes leaf and then chain as PEM.
func pemChain(leaf *x509.Certificate, chain []*x509.Certificate) []byte {
	out := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leaf.Raw})
	for _, c := range chain {
		if c == nil {
			continue
		}
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: c.Raw})...)
	}
	return out
}

// hostTier is the stored host result's own tier: the worst status of the
// layers the issuer gives it and of the signed layers the host's appraisal
// kept, so the tier is never above the verdict stored for the host. A kept
// layer whose status does not read is no affirming verdict.
func (a *Appraiser) hostTier(tenant string, host *appraisal.AttestationResult) (results.Tier, error) {
	layers, err := a.Issuer.Results(tenant, host)
	if err != nil {
		return "", fmt.Errorf("%w: %v", ErrHostNotAffirming, err)
	}
	tier := results.TierAffirming
	for _, l := range layers {
		tier = worse(tier, l.Status)
	}
	for _, token := range host.Results {
		tier = worse(tier, storedStatus(token))
	}
	return tier, nil
}

// withoutWithdrawn returns the certificates of chain whose fingerprints
// withdrawn (the platform trust-root withdrawals) does not hold. A nil entry is
// no certificate and is dropped.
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

// storedStatus is the status claim of a signed layer result (a compact
// JWS) kept on a stored host result, read without verifying the signature:
// it only lowers the host's tier, never raises it. A token that does not
// decode has none, which ranks below every tier.
func storedStatus(token string) results.Tier {
	var claims struct {
		Status results.Tier `json:"status"`
	}
	if storedClaims(token, &claims) != nil {
		return ""
	}
	return claims.Status
}

// storedVector is the trust vector of a signed layer result kept on a quote
// appraisal, read as storedStatus reads a status: it only worsens a claim. A
// token that does not decode or carries no vector is an error.
func storedVector(token string) (results.TrustVector, error) {
	var claims struct {
		TrustVector *results.TrustVector `json:"trust-vector"`
	}
	if err := storedClaims(token, &claims); err != nil {
		return results.TrustVector{}, fmt.Errorf("read a signed layer result: %w", err)
	}
	if claims.TrustVector == nil {
		return results.TrustVector{}, errors.New("a signed layer result carries no trust vector")
	}
	return *claims.TrustVector, nil
}

// storedClaims decodes the payload of token, a compact JWS, into claims
// without verifying the signature.
func storedClaims(token string, claims any) error {
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return errors.New("not a compact JWS")
	}
	payload, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return err
	}
	return json.Unmarshal(payload, claims)
}

// hostResult is step 1's stored host result.
func (a *Appraiser) hostResult(ctx context.Context, ev *Evidence, now time.Time) (*appraisal.ResultRecord, error) {
	record, found, err := a.Results.Latest(ctx, ev.Tenant, ev.HostAKCertificate.Raw)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrHostResultMissing, err)
	}
	if !found || record == nil {
		return nil, ErrHostResultMissing
	}
	result := record.Result
	if !result.Verified {
		return nil, ErrHostNotVerified
	}
	// A host whose own appraisal found it virtual cannot root a vm layer.
	if result.RootClass == claims.RootVirtual {
		return nil, ErrHostIsVirtual
	}
	for _, step := range []struct {
		name string
		err  error
	}{
		{appraisal.AppraisalCheckAKCertificate, ErrHostAKCheckMissing},
		{appraisal.AppraisalCheckQuote, ErrHostQuoteCheckMissing},
		{appraisal.AppraisalCheckEventLog, ErrHostEventLogCheckMissing},
		{appraisal.AppraisalCheckBaseline, ErrHostBootCheckMissing},
	} {
		if !passed(result.Checks, step.name) {
			return nil, step.err
		}
	}
	if result.CryptographicFailure {
		return nil, ErrHostNotAffirming
	}
	for _, c := range result.Checks {
		if c.Outcome == appraisal.AppraisalAbsent || c.Outcome == appraisal.AppraisalForged {
			return nil, fmt.Errorf("%w: check %s is %s", ErrHostNotAffirming, c.Name, c.Outcome)
		}
	}
	limit := a.MaxHostResultAge
	if limit <= 0 {
		limit = DefaultMaxHostResultAge
	}
	at := result.AppraisedAt
	if at.IsZero() || at.After(now) || now.Sub(at) > limit {
		return nil, ErrHostResultTooOld
	}
	return record, nil
}

func passed(checks []appraisal.AppraisalCheck, name string) bool {
	for _, c := range checks {
		if c.Name == name {
			return c.Outcome == appraisal.AppraisalPass
		}
	}
	return false
}

// anchors is a pool of the tenant's endorsements of kind, less the
// certificates withdrawn holds.
func (a *Appraiser) anchors(ctx context.Context, tenant string, kind appraisal.EndorsementKind, withdrawn map[string]struct{}) (*x509.CertPool, error) {
	list, err := a.Quotes.ListEndorsements(ctx, tenant, &appraisal.ListEndorsementsRequest{Kind: kind})
	if err != nil {
		return nil, fmt.Errorf("%w: read the %s endorsements: %v", ErrAppraiserConfig, kind, err)
	}
	pool := x509.NewCertPool()
	for _, e := range list.Endorsements {
		leaf, rest, err := evidence.ParseCertificatesPEM([]byte(e.CertificatePEM))
		if err != nil {
			return nil, fmt.Errorf("%w: parse a %s endorsement: %v", ErrAppraiserConfig, kind, err)
		}
		for _, c := range withoutWithdrawn(append([]*x509.Certificate{leaf}, rest...), withdrawn) {
			pool.AddCert(c)
		}
	}
	return pool, nil
}

// checkHostAK is the host AK part of step 1: the host AK certificate
// chains, through the delivered intermediates the platform trust-root store
// has not withdrawn, to the tenant's AK anchors it has not withdrawn.
func checkHostAK(ev *Evidence, akRoots *x509.CertPool, withdrawn map[string]struct{}, now time.Time) error {
	if _, err := evidence.VerifyAKCertificate(ev.HostAKCertificate, withoutWithdrawn(ev.HostAKChain, withdrawn), evidence.AKCertificateOptions{Roots: akRoots, Now: now}); err != nil {
		return fmt.Errorf("%w: %v", ErrHostAKRefused, err)
	}
	return nil
}

// checkHostEK is the host EK part of step 1.
func checkHostEK(ev *Evidence, roots *x509.CertPool, revoked []*x509.Certificate, withdrawn map[string]struct{}, now time.Time) error {
	if ev.HostEKCertificate == nil {
		return ErrHostEKMissing
	}
	chain := withoutWithdrawn(ev.HostEKChain, withdrawn)
	if err := evidence.VerifyEKCertificate(ev.HostEKCertificate, chain, evidence.EKCertificateOptions{Roots: roots, Now: now}); err != nil {
		return fmt.Errorf("%w: %v", ErrHostEKRefused, err)
	}
	if len(revoked) > 0 {
		pool := x509.NewCertPool()
		for _, issuer := range revoked {
			pool.AddCert(issuer)
		}
		if evidence.VerifyEKCertificate(ev.HostEKCertificate, chain, evidence.EKCertificateOptions{Roots: pool, Now: now}) == nil {
			return ErrHostEKRevokedIntermediate
		}
	}
	if evidence.HasVirtualTPMPolicy(ev.HostEKCertificate) || evidence.HasVirtualTPMPolicy(ev.HostAKCertificate) {
		return ErrHostIsVirtual
	}
	return ofEK(ev.HostAKCertificate, ev.HostEKCertificate, ErrHostEKNotOfHostAK)
}

// ofEK refuses with mismatch unless the AK certificate's permanent
// identifier is the EK certificate's.
func ofEK(ak, ek *x509.Certificate, mismatch error) error {
	want, err := ca.EKCertificatePermanentIdentifier(ek)
	if err != nil {
		return fmt.Errorf("%w: %v", mismatch, err)
	}
	got, err := permanentIdentifier(ak)
	if err != nil {
		return fmt.Errorf("%w: %v", mismatch, err)
	}
	if got != want {
		return mismatch
	}
	return nil
}

// checkVTPMEK is step 2; it returns the VM ID the subject names and the
// digest of the verified host EK it names beside it.
func (a *Appraiser) checkVTPMEK(ev *Evidence, ekRoots *x509.CertPool, withdrawn map[string]struct{}, now time.Time) (string, [sha256.Size]byte, error) {
	ek := ev.VTPMEKCertificate
	if ek == nil {
		return "", [sha256.Size]byte{}, ErrVTPMEKMissing
	}
	if len(withoutWithdrawn([]*x509.Certificate{a.EndorsementIntermediate}, withdrawn)) == 0 {
		return "", [sha256.Size]byte{}, fmt.Errorf("%w: the endorsement intermediate is withdrawn from the platform trust roots", ErrVTPMEKIssuer)
	}
	chain := withoutWithdrawn(ev.VTPMEKChain, withdrawn)
	intermediate := x509.NewCertPool()
	intermediate.AddCert(a.EndorsementIntermediate)
	if err := evidence.VerifyEKCertificate(ek, chain, evidence.EKCertificateOptions{Roots: intermediate, Now: now}); err != nil {
		if evidence.VerifyEKCertificate(ek, chain, evidence.EKCertificateOptions{Roots: ekRoots, Now: now}) == nil {
			return "", [sha256.Size]byte{}, ErrVTPMEKManufacturerRooted
		}
		return "", [sha256.Size]byte{}, fmt.Errorf("%w: %v", ErrVTPMEKIssuer, err)
	}
	if !evidence.HasVirtualTPMPolicy(ek) {
		return "", [sha256.Size]byte{}, ErrVTPMEKNotVirtual
	}
	vmID, named, err := evidence.ParseVirtualTPMSubject(ek.Subject.CommonName)
	if err != nil {
		return "", [sha256.Size]byte{}, fmt.Errorf("%w: %v", ErrVTPMEKSubject, err)
	}
	host, err := evidence.HostEKDigest(ev.HostEKCertificate.PublicKey)
	if err != nil {
		return "", [sha256.Size]byte{}, fmt.Errorf("%w: %v", ErrVTPMEKOtherHost, err)
	}
	if named != host {
		return "", [sha256.Size]byte{}, ErrVTPMEKOtherHost
	}
	return vmID, host, nil
}

// checkVTPMAK is step 3; it returns the vTPM attestation key.
func checkVTPMAK(ev *Evidence, chain []*x509.Certificate, akRoots *x509.CertPool, now time.Time) (crypto.PublicKey, error) {
	if ev.VTPMAKCertificate == nil {
		return nil, ErrVTPMAKMissing
	}
	key, err := evidence.VerifyAKCertificate(ev.VTPMAKCertificate, chain, evidence.AKCertificateOptions{Roots: akRoots, Now: now})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrVTPMAKRefused, err)
	}
	if !evidence.HasVirtualTPMPolicy(ev.VTPMAKCertificate) {
		return nil, ErrVTPMAKNotVirtual
	}
	if err := ofEK(ev.VTPMAKCertificate, ev.VTPMEKCertificate, ErrVTPMAKNotOfEK); err != nil {
		return nil, err
	}
	return key, nil
}

// bankHash is the hash of each register bank evidence.ParseQuote accepts.
var bankHash = map[tpm2.TPMAlgID]crypto.Hash{
	tpm2.TPMAlgSHA256: crypto.SHA256,
	tpm2.TPMAlgSHA384: crypto.SHA384,
	tpm2.TPMAlgSHA512: crypto.SHA512,
}

// checkBinding is step 4; it returns the binding digest the host quoted.
func checkBinding(ev *Evidence, vtpmAK crypto.PublicKey, stored appraisal.QuoteClock) ([]byte, error) {
	spki, err := x509.MarshalPKIXPublicKey(vtpmAK)
	if err != nil {
		return nil, fmt.Errorf("%w: encode the vTPM attestation key: %v", ErrBindingQuoteRefused, err)
	}
	digest, err := keyrelease.VTPMBindingDigest(ev.Params, ev.Nonce, spki)
	if errors.Is(err, keyrelease.ErrNoAllowedAlgorithm) {
		return nil, fmt.Errorf("%w: %v", ErrBindingHash, err)
	}
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBindingQuoteRefused, err)
	}
	if ev.Binding == nil {
		return nil, ErrBindingQuoteMissing
	}
	// The qualifying data is the digest's hash in the bank the quote
	// selects; the bank is read before the signature is checked, and the
	// signature then covers it.
	parsed, err := evidence.ParseQuote(ev.Binding.Attest)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBindingQuoteRefused, err)
	}
	bank, ok := bankHash[parsed.Bank]
	if !ok {
		return nil, fmt.Errorf("%w: register bank %v", ErrBindingQuoteRefused, parsed.Bank)
	}
	qualifying, err := keyrelease.VTPMQuoteQualifyingData(digest, bank)
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBindingQuoteRefused, err)
	}
	quote, err := evidence.VerifyQuote(evidence.QuoteInput{
		Attest:         ev.Binding.Attest,
		Signature:      ev.Binding.Signature,
		Key:            ev.HostAKCertificate.PublicKey,
		QualifyingData: qualifying,
		PCRs:           ev.Binding.PCRs,
	})
	if err != nil {
		return nil, fmt.Errorf("%w: %v", ErrBindingQuoteRefused, err)
	}
	if quote.Clock.ResetCount != stored.ResetCount || quote.Clock.RestartCount != stored.RestartCount {
		return nil, ErrHostRestarted
	}
	if quote.Clock.Clock < stored.Clock {
		return nil, ErrBindingQuoteStale
	}
	return digest, nil
}

// appraiseVMQuote is the VM quote part of step 5. It returns the VM
// quote appraisal's identifier, the appraisal identifier of the vm result,
// and the claims the layers of that appraisal make about the guest. The
// quote's own result is signed and kept here, so it runs only after
// checkBinding passed.
func (a *Appraiser) appraiseVMQuote(ctx context.Context, ev *Evidence, akChain []*x509.Certificate) (string, results.TrustVector, error) {
	none := results.TrustVector{}
	if ev.ReferenceValues == "" {
		return "", none, ErrReferenceValuesMissing
	}
	if _, err := a.Quotes.GetReferenceValues(ctx, ev.Tenant, &appraisal.GetReferenceValuesRequest{Name: ev.ReferenceValues}); err != nil {
		var missing *appraisal.RecordNotFoundError
		if errors.As(err, &missing) {
			return "", none, ErrReferenceValuesMissing
		}
		return "", none, fmt.Errorf("%w: %v", ErrReferenceValuesMissing, err)
	}
	if ev.Quote == nil {
		return "", none, ErrVMQuoteRefused
	}
	pcrs := make(map[uint32][]byte, len(ev.Quote.PCRs))
	for i, v := range ev.Quote.PCRs {
		if i < 0 {
			return "", none, fmt.Errorf("%w: register %d", ErrVMQuoteRefused, i)
		}
		pcrs[uint32(i)] = v
	}
	result, err := a.Quotes.AppraiseBoundVirtualQuote(ctx, ev.Tenant, &appraisal.AppraiseQuoteRequest{
		AKCertificatePEM: pemChain(ev.VTPMAKCertificate, akChain),
		Quote:            ev.Quote.Attest,
		Signature:        ev.Quote.Signature,
		Nonce:            ev.Nonce,
		PCRs:             pcrs,
		ReferenceValues:  ev.ReferenceValues,
		EventLog:         ev.EventLog,
		PCRBank:          ev.PCRBank,
		LaunchLog:        ev.MeasurementLog,
		IMALog:           ev.IMALog,
	})
	if err != nil {
		return "", none, fmt.Errorf("%w: %v", ErrVMQuoteRefused, err)
	}
	if !passed(result.Checks, appraisal.AppraisalCheckAKCertificate) || !passed(result.Checks, appraisal.AppraisalCheckQuote) {
		return "", none, ErrVMQuoteRefused
	}
	// A log that is present must replay. It is judged before the reference
	// values: a log that does not replay leaves them without a verdict, and
	// the refusal names the log.
	for _, log := range []struct {
		present bool
		check   string
	}{
		{len(ev.EventLog) > 0, appraisal.AppraisalCheckEventLog},
		{ev.MeasurementLog != nil, appraisal.AppraisalCheckLaunchLog},
		{ev.IMALog != nil, appraisal.AppraisalCheckIMALog},
	} {
		if log.present && !passed(result.Checks, log.check) {
			return "", none, fmt.Errorf("%w: the check %s did not pass", ErrVMQuoteRefused, log.check)
		}
	}
	// The launch log's check also passes when a register outside the
	// configured launch registers was left out of its replay.
	if index, found := unreplayedRegister(ev, result.Checks); found {
		return "", none, fmt.Errorf("%w: the measurement log records quoted register %d, which was not replayed", ErrVMQuoteRefused, index)
	}
	if !passed(result.Checks, appraisal.AppraisalCheckBaseline) {
		return "", none, ErrVMRegisterNotInReferenceValues
	}
	if !result.Verified || result.CryptographicFailure {
		return "", none, ErrVMQuoteRefused
	}
	if result.ID == "" {
		return "", none, fmt.Errorf("%w: the appraisal has no identifier", ErrVMQuoteRefused)
	}
	guest, err := a.guestClaims(ev.Tenant, result)
	if err != nil {
		return "", none, fmt.Errorf("%w: %v", ErrVMQuoteRefused, err)
	}
	return result.ID, guest, nil
}

// unreplayedRegister returns a register of the VM quote that ev's
// measurement log has an entry on in the quoted bank and that the passing
// launch-log check does not name as replayed. The check's reason is the
// appraiser's record of what it replayed: "replayed launch PCR 16, 17 in
// bank sha256", then what it left out. A reason that does not read names no
// register, so every quoted register the log records is then unreplayed.
func unreplayedRegister(ev *Evidence, checks []appraisal.AppraisalCheck) (int, bool) {
	replayed := map[string]bool{}
	for _, c := range checks {
		if c.Name != appraisal.AppraisalCheckLaunchLog {
			continue
		}
		scope, ok := strings.CutPrefix(c.Reason, "replayed launch PCR ")
		if !ok {
			continue
		}
		if list, _, ok := strings.Cut(scope, " in bank "); ok {
			for _, index := range strings.Split(list, ", ") {
				replayed[index] = true
			}
		}
	}
	for i := range ev.MeasurementLog {
		e := &ev.MeasurementLog[i]
		if _, quoted := ev.Quote.PCRs[e.PCR]; quoted && e.Bank == ev.PCRBank && !replayed[strconv.Itoa(e.PCR)] {
			return e.PCR, true
		}
	}
	return 0, false
}

// guestClaims is what the layers of the VM quote's appraisal claim for the
// guest's executables and configuration: for each the worst value of any
// layer, and no claim where no layer makes one. The layers are those the
// issuer gives the appraisal's checks and those the quote appraiser's own
// issuer signed and kept, so the vm result is never above a signed verdict.
// An event of the boot event log that neither the log's own facts nor a
// stage table places leaves the quote verified and its layer's executables
// at a warning.
func (a *Appraiser) guestClaims(tenant string, quote *appraisal.AttestationResult) (results.TrustVector, error) {
	layers, err := a.Issuer.Results(tenant, quote)
	if err != nil {
		return results.TrustVector{}, err
	}
	vectors := make([]results.TrustVector, 0, len(layers)+len(quote.Results))
	for _, l := range layers {
		vectors = append(vectors, l.TrustVector)
	}
	for _, token := range quote.Results {
		v, err := storedVector(token)
		if err != nil {
			return results.TrustVector{}, err
		}
		vectors = append(vectors, v)
	}
	var guest results.TrustVector
	for _, v := range vectors {
		guest.Executables = worseClaim(guest.Executables, v.Executables)
		guest.Configuration = worseClaim(guest.Configuration, v.Configuration)
	}
	return guest, nil
}

// worseClaim is the worse of two claims: a higher value is worse, zero is
// none, and a negative one is malformed and contraindicates.
func worseClaim(a, b results.Value) results.Value {
	if a < 0 || b < 0 {
		return results.ValueContraindicated
	}
	return max(a, b)
}

// tierRank orders tiers from best to worst.
func tierRank(t results.Tier) int {
	switch t {
	case results.TierAffirming:
		return 0
	case results.TierWarning:
		return 1
	case results.TierContraindicated:
		return 2
	default:
		return 3
	}
}

// worse is the lower of two tiers.
func worse(a, b results.Tier) results.Tier {
	if tierRank(a) >= tierRank(b) {
		return a
	}
	return b
}
