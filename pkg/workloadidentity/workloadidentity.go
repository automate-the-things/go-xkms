// Package workloadidentity is the issuance condition of SPEC row
// attested-workload-identity (docs/attested-workload-identity/engineering.md):
// a service identity (x509-svid, kind svc) for a unit instance is issued
// only when the requesting node's current attestation result is affirming,
// its measurement log holds the instance's launch measurement, and that
// measurement is signed for a release of the named service.
//
// The package decides and names what every issuing path refuses and asks for
// alike; the CA signs. Callers (the ACME x509-svid
// finalize path and SignCSR with kind svc) ask Gate.Decide before signing
// and put the Grant's evidence and lifetime on the certificate.
package workloadidentity

import (
	"bytes"
	"context"
	"crypto"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/ca/attestext"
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
	// request carries no attestation result, or carries only one of the
	// result identifier and the launch measurement.
	ErrSVIDAttestationRequired = errors.New("workloadidentity: the request carries no attestation result and launch measurement")

	// ErrSVIDAttestationNotAffirming: the result is not the caller's, not
	// affirming, or outside its validity.
	ErrSVIDAttestationNotAffirming = errors.New("workloadidentity: the attestation result is not the caller's, not affirming or outside its validity")

	// ErrSVIDLaunchMeasurementAbsent: the launch measurement is not in the
	// result's measurement log.
	ErrSVIDLaunchMeasurementAbsent = errors.New("workloadidentity: the launch measurement is not in the attestation result's measurement log")

	// ErrSVIDReleaseNotSigned: the launch measurement is not signed by the
	// tenant's release signing key for a release of the named service.
	ErrSVIDReleaseNotSigned = errors.New("workloadidentity: the launch measurement is not signed for a release of the service")

	// ErrSVIDLifetimeInvalid: the requested lifetime is negative or longer
	// than MaxLifetime.
	ErrSVIDLifetimeInvalid = errors.New("workloadidentity: the requested lifetime is negative or longer than 24 hours")

	// ErrResultNotFound is returned by a Results store that holds no result
	// of that identifier for that tenant.
	ErrResultNotFound = errors.New("workloadidentity: attestation result not found")

	// ErrAppraisalUnavailable: the attestation result or release signature
	// could not be read (no store configured, or the store failed). The
	// request is refused; nothing is issued.
	ErrAppraisalUnavailable = errors.New("workloadidentity: the attestation result or release signature could not be read")
)

// Result is a stored attestation result as the Verifier (SPEC row
// attestation-verifier) keeps it for later relying-party decisions.
type Result struct {
	// ID identifies the result; it is the certificate's evidence reference.
	ID string
	// Tenant is the tenant the node belongs to.
	Tenant string
	// Node is the mTLS identity of the node the result belongs to.
	Node string
	// Affirming is true only when the appraisal passed every check.
	Affirming bool
	// AppraisedAt is when the evidence was appraised.
	AppraisedAt time.Time
	// ValidUntil is when the result stops being affirming for relying
	// parties: the earliest of the tenant's maximum result age, a newer
	// result for the node that is not affirming, and the revocation of the
	// node's identity (attested-key-release/engineering.md section 7).
	ValidUntil time.Time
	// LaunchRegisters names the hash and holds the digest of the
	// launch-register values in the result.
	LaunchRegisters LaunchRegisters
	// LaunchMeasurements are the launch entries of the result's
	// measurement log.
	LaunchMeasurements [][]byte
}

// LaunchRegisters is the digest of the launch-register values of a result.
type LaunchRegisters struct {
	Algorithm crypto.Hash // SHA-256, SHA-384 or SHA-512
	Digest    []byte
}

// Results reads stored attestation results. It is the attestation-verifier
// seam. A store with no such result for the tenant returns
// ErrResultNotFound.
type Results interface {
	Result(ctx context.Context, tenant, id string) (Result, error)
}

// Releases answers whether the tenant's release signing key signed digest
// as a launch measurement of a release of service (the SPIFFE path segment
// "<name>.<namespace>").
type Releases interface {
	Signed(ctx context.Context, tenant, service string, digest []byte) (bool, error)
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
	// ResultID names the node's attestation result (new field).
	ResultID string
	// LaunchMeasurement is the instance's launch-measurement digest (new
	// field).
	LaunchMeasurement []byte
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
	Evidence *attestext.AttestationEvidence
}

// Extensions returns the certificate extensions the grant requires: the
// tp-attestationEvidence extension when the grant carries evidence.
func (g Grant) Extensions() ([]pkix.Extension, error) {
	if g.Evidence == nil {
		return nil, nil
	}
	ext, err := attestext.CreateAttestationEvidenceExtension(*g.Evidence)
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

// NewGate returns a gate reading results and release signatures from the
// given seams. Either may be nil: a request that carries an attestation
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
// Every renewal is a new Decide with the node's current result.
func (g *Gate) Decide(ctx context.Context, req Request) (Grant, error) {
	lifetime, err := Lifetime(req.Lifetime)
	if err != nil {
		return Grant{}, err
	}
	hasResult, hasDigest := req.ResultID != "", len(req.LaunchMeasurement) > 0
	if !hasResult && !hasDigest {
		if req.Required {
			return Grant{}, ErrSVIDAttestationRequired
		}
		return Grant{Lifetime: lifetime}, nil
	}
	if !hasResult || !hasDigest {
		return Grant{}, &errs.Detail{Err: ErrSVIDAttestationRequired, Detail: "the result identifier and the launch measurement come together"}
	}

	if g.results == nil || g.releases == nil {
		return Grant{}, &errs.Detail{Err: ErrAppraisalUnavailable, Detail: "no attestation result or release signature store is configured"}
	}
	res, err := g.results.Result(ctx, req.Tenant, req.ResultID)
	if errors.Is(err, ErrResultNotFound) {
		return Grant{}, &errs.Joined{Lead: ErrSVIDAttestationNotAffirming, Detail: "result " + req.ResultID, Cause: err}
	}
	if err != nil {
		return Grant{}, &errs.Joined{Lead: ErrAppraisalUnavailable, Detail: "result " + req.ResultID, Cause: err}
	}
	if reason := g.notAffirming(req, res); reason != "" {
		return Grant{}, &errs.Detail{Err: ErrSVIDAttestationNotAffirming, Detail: "result " + req.ResultID + ": " + reason}
	}
	if !containsDigest(res.LaunchMeasurements, req.LaunchMeasurement) {
		return Grant{}, &errs.Detail{Err: ErrSVIDLaunchMeasurementAbsent, Detail: "result " + req.ResultID}
	}
	signed, err := g.releases.Signed(ctx, req.Tenant, req.Service, req.LaunchMeasurement)
	if err != nil {
		return Grant{}, &errs.Joined{Lead: ErrAppraisalUnavailable, Detail: "release signature of service " + req.Service, Cause: err}
	}
	if !signed {
		return Grant{}, &errs.Detail{Err: ErrSVIDReleaseNotSigned, Detail: "service " + req.Service}
	}

	ev, err := evidenceOf(res)
	if err != nil {
		return Grant{}, err
	}
	return Grant{Lifetime: lifetime, Evidence: ev}, nil
}

// notAffirming returns why res may not ground this request, or "".
func (g *Gate) notAffirming(req Request, res Result) string {
	now := g.now()
	switch {
	case res.ID != req.ResultID:
		return "store returned another result"
	case req.Tenant == "" || res.Tenant != req.Tenant:
		return "result of another tenant"
	case req.Caller == "" || res.Node != req.Caller:
		return "result of another node"
	case !res.Affirming:
		return "not affirming"
	case res.AppraisedAt.IsZero() || res.AppraisedAt.After(now):
		return "appraisal time missing or in the future"
	case res.ValidUntil.IsZero() || !now.Before(res.ValidUntil):
		return "outside its validity"
	}
	return ""
}

func containsDigest(log [][]byte, digest []byte) bool {
	for _, entry := range log {
		if bytes.Equal(entry, digest) {
			return true
		}
	}
	return false
}

// evidenceOf builds the tp-attestationEvidence value of res and checks it
// encodes, so a grant always yields its extension.
func evidenceOf(res Result) (*attestext.AttestationEvidence, error) {
	ev := &attestext.AttestationEvidence{
		VerdictID:          res.ID,
		PCRDigestAlgorithm: res.LaunchRegisters.Algorithm,
		PCRDigest:          res.LaunchRegisters.Digest,
		AttestedAt:         res.AppraisedAt,
	}
	if _, err := attestext.CreateAttestationEvidenceExtension(*ev); err != nil {
		return nil, &errs.Joined{Lead: ErrSVIDAttestationNotAffirming, Detail: "result " + res.ID + " launch registers", Cause: err}
	}
	return ev, nil
}
