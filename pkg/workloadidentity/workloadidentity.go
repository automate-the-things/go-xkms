// Package workloadidentity is the issuance condition of SPEC row
// attested-workload-identity (docs/attested-workload-identity/engineering.md):
// a service identity (x509-svid, kind svc) for a unit instance is issued
// only when the requesting node's current attestation result is affirming,
// rests on evidence younger than half the lifetime asked for, and holds the
// instance's value as a proven and listed entry of its measurement log,
// checked against a set of the identity's tenant that still lists the value
// for the named service.
//
// The package decides; it does not issue. Callers (the ACME x509-svid
// finalize path and SignCSR with kind svc) ask Gate.Decide before signing
// and put the Grant's evidence and lifetime on the certificate. A refusal
// that rests on what a store holds is a RefusalError: its text is for the
// caller, its Cause for the audit record.
package workloadidentity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"slices"
	"strconv"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/ca"
	"github.com/jeremyhahn/go-xkms/pkg/errs"
)

const (
	// DefaultLifetime is a service certificate's lifetime when the request
	// names none (engineering.md section 2).
	DefaultLifetime = time.Hour

	// MaxLifetime is the longest lifetime a request may ask for; anything
	// longer is refused.
	MaxLifetime = 24 * time.Hour
)

var (
	// ErrSVIDAttestationRequired: the tenant requires the condition and the
	// request carries no attestation result, or the request carries only one
	// of the result identifier and the log value.
	ErrSVIDAttestationRequired = errors.New("workloadidentity: the request does not carry both an attestation result and a log value")

	// ErrSVIDAttestationNotAffirming: the result is not one of the caller's,
	// is not affirming, or rests on evidence that is too old.
	ErrSVIDAttestationNotAffirming = errors.New("workloadidentity: the attestation result is not the caller's, not affirming or too old")

	// ErrSVIDEvidenceTooOld is the ErrSVIDAttestationNotAffirming that a new
	// round of attestation cures: the caller's own affirming result rests on
	// evidence past its freshness, or not younger than half the lifetime
	// asked for. errors.Is matches both errors.
	ErrSVIDEvidenceTooOld error = &errs.Detail{Err: ErrSVIDAttestationNotAffirming, Detail: "a new round of attestation is wanted"}

	// ErrSVIDLogValueAbsent: the value is not a proven and listed entry of
	// the result's measurement log.
	ErrSVIDLogValueAbsent = errors.New("workloadidentity: the value is not a proven and listed entry of the attestation result's measurement log")

	// ErrSVIDReleaseNotSigned: no set of the identity's tenant that the
	// value was checked against lists it now for the named service.
	ErrSVIDReleaseNotSigned = errors.New("workloadidentity: the value is not signed for a release of the service")

	// ErrSVIDLifetimeInvalid: the requested lifetime is negative or longer
	// than MaxLifetime.
	ErrSVIDLifetimeInvalid = errors.New("workloadidentity: the requested lifetime is negative or longer than 24 hours")

	// ErrResultNotFound is returned by a Results store that holds no result
	// of that identifier for that node.
	ErrResultNotFound = errors.New("workloadidentity: attestation result not found")

	// ErrAppraisalUnavailable: the attestation result or the signed set
	// could not be read (no store configured, or the store failed). The
	// request is refused; nothing is issued.
	ErrAppraisalUnavailable = errors.New("workloadidentity: the attestation result or the signed set could not be read")
)

// RefusalError is a refused issuance. Its text is safe to hand to the
// caller: it says which condition failed and nothing of another tenant or
// node. Cause is for the audit record alone and is not in the text.
type RefusalError struct {
	// Err is the typed error of the condition that failed.
	Err error
	// Detail names what the request asked for.
	Detail string
	// Cause says why the condition failed.
	Cause string
}

// Error implements the error interface; it leaves Cause out.
func (e *RefusalError) Error() string { return e.Err.Error() + ": " + e.Detail }

// Unwrap returns the typed error of the condition that failed.
func (e *RefusalError) Unwrap() error { return e.Err }

// Result is a stored attestation result as the Verifier (SPEC row
// attestation-verifier) keeps it for later relying-party decisions, with
// the standing of its node at the moment it is read.
type Result struct {
	// ID identifies the result; it is the certificate's evidence reference.
	ID string
	// Tenant is the tenant the node is enrolled in. It need not be the
	// tenant of the identity asked for: one node serves several tenants.
	Tenant string
	// Node is the mTLS identity of the node the result belongs to.
	Node string
	// Affirming is true only when the appraisal passed every check and
	// nothing has ended the node's standing since: no newer result of the
	// node that is not affirming, no hold on it, no revocation of its
	// identity.
	Affirming bool
	// EvidenceAt is the time of the result's evidence, by the server's
	// clock.
	EvidenceAt time.Time
	// AppraisedAt is when the evidence was appraised.
	AppraisedAt time.Time
	// ValidUntil is when the evidence passes the freshness window of row
	// identity-standing. What else ends a result clears Affirming.
	ValidUntil time.Time
	// LogRegisters names the hash and holds the digest of the values of the
	// registers the measurement log covers.
	LogRegisters LogRegisters
	// LogEntries are the entries of the result's measurement log.
	LogEntries []LogEntry
}

// LogRegisters is the digest of the values of the registers a result's
// measurement log covers.
type LogRegisters struct {
	Algorithm crypto.Hash // SHA-256, SHA-384 or SHA-512
	Digest    []byte
}

// LogEntry is one entry of a result's measurement log, as the Verifier
// reports it.
type LogEntry struct {
	// Register and Bank name the register the value was extended into.
	Register int
	Bank     string
	// Value is the measured bytes (the Verifier's measurement).
	Value []byte
	// SetOwner and SetName name the signed set the entry is checked
	// against: the tenant that owns the set, and the set's name.
	SetOwner string
	SetName  string
	// Proven is true when the log replays to the quoted register, so the
	// value was measured into it.
	Proven bool
	// Listed is true when the set listed the value at the appraisal.
	Listed bool
}

// Results reads stored attestation results. It is the attestation-verifier
// seam. A store with no such result for the node returns ErrResultNotFound,
// also when the identifier is another node's.
type Results interface {
	Result(ctx context.Context, node, id string) (Result, error)
}

// Releases reads the signed sets as they are now.
type Releases interface {
	// Services returns the services ("<name>.<namespace>") for which the
	// set the entry names lists the entry's value on its register and bank
	// at this moment: the model of the environment of each reference value
	// that lists it (Environment.Model of pkg/attestation/refvalue). A
	// value that was withdrawn, and a set that is retired, gone or not
	// validly signed, yield none. An error means that the store did not
	// answer.
	Services(ctx context.Context, entry LogEntry) ([]string, error)
}

// Request is one service-identity issuance under this row.
type Request struct {
	// Tenant is the tenant of the identity, already authorized by the
	// workload-identity checks.
	Tenant string
	// Caller is the authenticated mTLS identity of the requesting node.
	Caller string
	// Service is the "<name>.<namespace>" segment of the SPIFFE ID.
	Service string
	// ResultID names the node's attestation result (attestation_result).
	ResultID string
	// LogValue is the instance's value in the result's measurement log
	// (log_value).
	LogValue []byte
	// Lifetime is the requested lifetime; zero means DefaultLifetime.
	Lifetime time.Duration
	// Required is the tenant setting that requires the condition.
	Required bool
}

// Grant is the decision to issue.
type Grant struct {
	// Lifetime is the certificate's validity period.
	Lifetime time.Duration
	// Evidence is the tp-attestationEvidence value of the certificate; nil
	// when the request carried no attestation result and the tenant does
	// not require one (plain workload-identity issuance).
	Evidence *ca.AttestationEvidence
}

// Extensions returns the certificate extensions the grant requires: the
// tp-attestationEvidence extension when the grant carries evidence.
func (g Grant) Extensions() ([]pkix.Extension, error) {
	if g.Evidence == nil {
		return nil, nil
	}
	ext, err := ca.CreateAttestationEvidenceExtension(*g.Evidence)
	if err != nil {
		return nil, fmt.Errorf("workloadidentity: evidence extension for result %q: %w", g.Evidence.VerdictID, err)
	}
	return []pkix.Extension{ext}, nil
}

// Gate decides service-identity issuance.
type Gate struct {
	results  Results
	releases Releases
	now      func() time.Time
}

// Option configures a Gate.
type Option func(*Gate)

// WithClock sets the gate's clock (tests).
func WithClock(now func() time.Time) Option {
	return func(g *Gate) { g.now = now }
}

// NewGate returns a gate reading results and signed sets from the given
// seams. Either may be nil: a request that carries an attestation
// result is then refused with ErrAppraisalUnavailable.
func NewGate(results Results, releases Releases, opts ...Option) *Gate {
	g := &Gate{results: results, releases: releases, now: time.Now}
	for _, o := range opts {
		o(g)
	}
	return g
}

// Lifetime resolves a requested lifetime: zero is DefaultLifetime; a
// negative lifetime or one longer than MaxLifetime is refused.
func Lifetime(requested time.Duration) (time.Duration, error) {
	switch {
	case requested == 0:
		return DefaultLifetime, nil
	case requested < 0 || requested > MaxLifetime:
		return 0, &errs.Detail{Err: ErrSVIDLifetimeInvalid, Detail: requested.String()}
	default:
		return requested, nil
	}
}

// Decide applies the issuance condition (engineering.md section 3) to one
// request. A request carrying an attestation result is judged whether or
// not the tenant requires it; a request carrying none is refused when the
// tenant requires the condition, and otherwise granted without evidence.
// Every renewal is a new Decide on evidence newer than the one before it.
func (g *Gate) Decide(ctx context.Context, req Request) (Grant, error) {
	lifetime, err := Lifetime(req.Lifetime)
	if err != nil {
		return Grant{}, err
	}
	hasResult, hasValue := req.ResultID != "", len(req.LogValue) > 0
	if !hasResult && !hasValue {
		if req.Required {
			return Grant{}, ErrSVIDAttestationRequired
		}
		return Grant{Lifetime: lifetime}, nil
	}
	if !hasResult || !hasValue {
		return Grant{}, &errs.Detail{Err: ErrSVIDAttestationRequired, Detail: "the two come together"}
	}

	if g == nil || g.results == nil || g.releases == nil {
		return Grant{}, &errs.Detail{Err: ErrAppraisalUnavailable, Detail: "no store of attestation results or signed sets is configured"}
	}
	res, err := g.ownResult(ctx, req)
	if err != nil {
		return Grant{}, err
	}
	if err := g.judgeResult(res, lifetime); err != nil {
		return Grant{}, err
	}
	if err := g.judgeValue(ctx, req, res); err != nil {
		return Grant{}, err
	}
	ev, err := evidenceOf(res)
	if err != nil {
		return Grant{}, err
	}
	return Grant{Lifetime: lifetime, Evidence: ev}, nil
}

// ownResult reads the result the request names. A result that is unknown
// and a result of another node or tenant get one answer: which of them it
// was is in the refusal's Cause alone.
func (g *Gate) ownResult(ctx context.Context, req Request) (Result, error) {
	refuse := func(sentinel error, cause string) (Result, error) {
		return Result{}, &RefusalError{Err: sentinel, Detail: resultDetail(req.ResultID), Cause: cause}
	}
	if req.Caller == "" {
		return refuse(ErrSVIDAttestationNotAffirming, "the request has no authenticated caller")
	}
	res, err := g.results.Result(ctx, req.Caller, req.ResultID)
	switch {
	case errors.Is(err, ErrResultNotFound):
		return refuse(ErrSVIDAttestationNotAffirming, err.Error())
	case err != nil:
		return refuse(ErrAppraisalUnavailable, err.Error())
	case res.ID != req.ResultID:
		return refuse(ErrSVIDAttestationNotAffirming, "the store returned result "+strconv.Quote(res.ID))
	case res.Node != req.Caller:
		return refuse(ErrSVIDAttestationNotAffirming, "the result is of node "+strconv.Quote(res.Node)+" of tenant "+strconv.Quote(res.Tenant))
	}
	return res, nil
}

// judgeResult refuses a result of the caller's own that may not ground a
// certificate of the given lifetime now. A renewal is due at half the
// lifetime, so evidence that must be younger than that never grounds both a
// certificate and its renewal.
func (g *Gate) judgeResult(res Result, lifetime time.Duration) error {
	refuse := func(sentinel error, cause string) error {
		return &RefusalError{Err: sentinel, Detail: resultDetail(res.ID), Cause: cause}
	}
	now := g.now()
	switch {
	case !res.Affirming:
		return refuse(ErrSVIDAttestationNotAffirming, "the result is not affirming")
	case res.AppraisedAt.IsZero() || res.AppraisedAt.After(now):
		return refuse(ErrSVIDAttestationNotAffirming, "the time of the appraisal is missing or in the future")
	case res.EvidenceAt.IsZero() || res.EvidenceAt.After(now):
		return refuse(ErrSVIDAttestationNotAffirming, "the time of the evidence is missing or in the future")
	case res.ValidUntil.IsZero():
		return refuse(ErrSVIDAttestationNotAffirming, "the result has no end of validity")
	case !now.Before(res.ValidUntil):
		return refuse(ErrSVIDEvidenceTooOld, "the evidence is past its freshness")
	case now.Sub(res.EvidenceAt) >= lifetime/2:
		return refuse(ErrSVIDEvidenceTooOld, "the evidence is not younger than half the lifetime of "+lifetime.String())
	}
	return nil
}

// judgeValue judges the request's value twice: it is a proven and listed
// entry of the result's log, and a set of the identity's tenant that such an
// entry names lists it now for the service. One entry must meet all of it:
// a value may be in the log several times, under several sets.
func (g *Gate) judgeValue(ctx context.Context, req Request, res Result) error {
	type place struct {
		set, bank string
		register  int
	}
	var inLog, ofTenant bool
	asked := make(map[place]struct{})
	service := "service " + strconv.Quote(req.Service)
	for _, entry := range res.LogEntries {
		if !entry.Proven || !entry.Listed || !bytes.Equal(entry.Value, req.LogValue) {
			continue
		}
		inLog = true
		if req.Tenant == "" || entry.SetOwner != req.Tenant {
			continue
		}
		ofTenant = true
		at := place{set: entry.SetName, bank: entry.Bank, register: entry.Register}
		if _, done := asked[at]; done {
			continue // another instance of the same value
		}
		asked[at] = struct{}{}
		services, err := g.releases.Services(ctx, entry)
		if err != nil {
			return &RefusalError{Err: ErrAppraisalUnavailable, Detail: service, Cause: "signed set " + strconv.Quote(entry.SetName) + ": " + err.Error()}
		}
		if req.Service != "" && slices.Contains(services, req.Service) {
			return nil
		}
	}
	switch {
	case !inLog:
		return &RefusalError{Err: ErrSVIDLogValueAbsent, Detail: resultDetail(res.ID), Cause: "no entry with the value is both proven and listed"}
	case !ofTenant:
		return &RefusalError{Err: ErrSVIDReleaseNotSigned, Detail: service, Cause: "the value was checked against sets of other tenants only"}
	default:
		return &RefusalError{Err: ErrSVIDReleaseNotSigned, Detail: service, Cause: "no set of the tenant lists the value for the service now"}
	}
}

func resultDetail(id string) string { return "result " + strconv.Quote(id) }

// evidenceOf builds the tp-attestationEvidence value of res and checks it
// encodes, so a grant always yields its extension.
func evidenceOf(res Result) (*ca.AttestationEvidence, error) {
	ev := &ca.AttestationEvidence{
		VerdictID:          res.ID,
		PCRDigestAlgorithm: res.LogRegisters.Algorithm,
		PCRDigest:          res.LogRegisters.Digest,
		AttestedAt:         res.AppraisedAt,
	}
	if _, err := ca.CreateAttestationEvidenceExtension(*ev); err != nil {
		return nil, &RefusalError{Err: ErrSVIDAttestationNotAffirming, Detail: resultDetail(res.ID), Cause: "the log registers do not encode: " + err.Error()}
	}
	return ev, nil
}
