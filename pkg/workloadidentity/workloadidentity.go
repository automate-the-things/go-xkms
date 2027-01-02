// Package workloadidentity is the issuance condition of SPEC row
// attested-workload-identity (docs/attested-workload-identity/engineering.md):
// a service identity (x509-svid, kind svc) for an instance is issued only
// when the requesting node's attestation result is affirming on recent
// evidence, the instance's log value is a proven and listed entry of that
// result's measurement log, and the signed set the entry names belongs to
// the identity's tenant and still lists the value for the named service.
//
// The package decides; it does not issue. Callers (the ACME x509-svid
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
	"slices"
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

	// decisionLimit is how long one store may take for one answer, and how long
	// the closing calls of a decision may take together: a grant rests on a
	// moment no longer ago than this.
	decisionLimit = 10 * time.Second
)

var (
	// ErrSVIDAttestationRequired: the tenant requires the condition and the
	// request carries neither an attestation result nor a log value, or the
	// request carries one of the two without the other.
	ErrSVIDAttestationRequired = errors.New("workloadidentity: the request does not carry an attestation result and a log value")

	// ErrSVIDAttestationNotAffirming: the result is unknown, not the
	// caller's or no longer the caller's current one, not affirming, outside
	// its validity, or from evidence too old for the lifetime asked for.
	ErrSVIDAttestationNotAffirming = errors.New("workloadidentity: the attestation result is not the caller's, not affirming or outside its validity")

	// ErrSVIDEvidenceTooOld is wrapped beside ErrSVIDAttestationNotAffirming
	// when age is all that is wrong: the caller's own result, its log value
	// and the signed set passed every other check. A new attestation round
	// by the node is wanted, and then the same request with its result.
	ErrSVIDEvidenceTooOld = errors.New("workloadidentity: the evidence is too old, a new attestation round is wanted")

	// ErrSVIDLogValueAbsent: the log value is not a proven and listed entry
	// of the result's measurement log.
	ErrSVIDLogValueAbsent = errors.New("workloadidentity: the log value is not a proven and listed entry of the attestation result's measurement log")

	// ErrSVIDReleaseNotSigned: no signed set of the identity's tenant that
	// an entry of the log names lists the log value for the named service.
	ErrSVIDReleaseNotSigned = errors.New("workloadidentity: the log value is not signed for a release of the service")

	// ErrSVIDLifetimeInvalid: the requested lifetime is negative or longer
	// than MaxLifetime.
	ErrSVIDLifetimeInvalid = errors.New("workloadidentity: the requested lifetime is negative or longer than 24 hours")

	// ErrResultNotFound is returned by a Results store when the identifier
	// is not, or is no longer, that of the node's current result.
	ErrResultNotFound = errors.New("workloadidentity: attestation result not found")

	// ErrAppraisalUnavailable: the attestation result or the signed set
	// could not be read (no store configured, or the store failed, took too
	// long or answered after the request's context had ended). The request is
	// refused; nothing is issued.
	ErrAppraisalUnavailable = errors.New("workloadidentity: the attestation result or the signed set could not be read")
)

// Result is a stored attestation result as the Verifier (SPEC row
// attestation-verifier) keeps it, with the standing of its node (SPEC row
// identity-standing) at the time it is read.
type Result struct {
	// ID identifies the result; it is the certificate's evidence reference.
	ID string
	// Node is the identity of the node the result belongs to, in the form
	// of Request.Caller. The node may be enrolled in another tenant than
	// the one the certificate names.
	Node string
	// Affirming is true only when the appraisal passed every check and
	// nothing has ended the node's standing since: no hold, no revocation of
	// the node's identity. A newer result ends it too, and then a store no
	// longer answers with this one (Results).
	Affirming bool
	// EvidenceAt is the time of the result's evidence: when the server
	// received it.
	EvidenceAt time.Time
	// AppraisedAt is when the evidence was appraised.
	AppraisedAt time.Time
	// ValidUntil is when the evidence stops counting for any use: the end
	// of the freshness window that starts at EvidenceAt.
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
// judged it.
type LogEntry struct {
	// PCR and Bank name the register the entry was measured into.
	PCR  int
	Bank string
	// Value is the entry's own value, the form in which a signed set lists
	// it: what this entry alone leaves in its register at the register's
	// reset value.
	Value []byte
	// SetOwner is the tenant that owns the signed set the entry is checked
	// against, and SetName the name of that set.
	SetOwner string
	SetName  string
	// Proven is true when the log replays to the quoted register.
	Proven bool
	// Listed is true when the set listed the value at the appraisal.
	Listed bool
}

// Results reads the current attestation result of a node. It is the seam to
// the Verifier and the standing record. node is Request.Caller. A store
// answers only for the node's current result, the one of its newest evidence:
// for an identifier that is not that one it returns ErrResultNotFound,
// whether the identifier is unknown, another node's, or that of an earlier
// result of this node, affirming or not. Result returns when ctx is done.
type Results interface {
	Result(ctx context.Context, node, id string) (Result, error)
}

// Releases answers whether the signed set an entry names (SetOwner,
// SetName) lists the entry's value on its register now, in a reference
// value that names service, "<name>.<namespace>", as the model of its
// environment (refvalue.Environment.Model). A set that is gone, that names
// no service there, or that names another one, does not. The answer comes
// from the signed set as it is at the time of the call, never from Proven
// or Listed. Signed returns when ctx is done.
type Releases interface {
	Signed(ctx context.Context, entry LogEntry, service string) (bool, error)
}

// Request is one service-identity issuance under this row.
type Request struct {
	// Tenant is the tenant the SPIFFE ID names, already authorized by the
	// workload-identity checks.
	Tenant string
	// Caller is the identity of the requesting node as its connection
	// proved it, never a field of the request.
	Caller string
	// Service is the "<name>.<namespace>" segment of the SPIFFE ID.
	Service string
	// ResultID names the node's attestation result (attestation_result).
	ResultID string
	// LogValue is the instance's value in the node's measurement log
	// (log_value), compared with LogEntry.Value.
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
// seams. Either may be nil: a request that carries an attestation result is
// then refused with ErrAppraisalUnavailable.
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
//
// An unknown result, one of another node or tenant and one that is no longer
// the node's current result get the same error, in type and in text.
//
// Once a signed set approved an entry of the result's log, four closing calls
// follow: the result, that set about that entry, the result, the set. The two
// stores share no revision, so no order of calls shows both as they are when
// the grant is given. What a grant promises is one moment, between the set's
// answer in the second closing call and the read of the result in the third, at
// which the result was the caller's current one, affirming, with the approved
// entry in its log, and the set listed that entry for the service. Each store
// said so before that moment and again after it, and the two reads of the result
// agree in all the grant rests on: identifier, standing, registers, entry and
// times (evidence, appraisal, end of validity). Any difference is refused at once
// and never asked about again. A change made and undone between two answers of its
// store is not seen.
//
// So a release withdrawn while any read of the result is pending grounds nothing,
// and neither does a result that is replaced or loses its standing before the
// last read of it. A change after the last answer of its own store, for the result
// while the set gives its last answer, comes after that moment and is not seen, as
// one after the grant is not. The closing calls may take decisionLimit together, by
// the process's own clock, so the moment is no longer ago than that when the grant
// is given; past it, or when a store gives no answer in that time, the refusal is
// ErrAppraisalUnavailable.
//
// That holds for every call, the first ones included: an answer that comes after
// decisionLimit, or after ctx has ended, is not used, whether it approves or
// refuses, and the refusal wraps the cause of the context. A signed set that cannot
// be read is reported as that with its own cause, whatever the result says.
//
// The clock is read last, after both stores answered, and that one reading
// judges every time of the result. Age comes last among the refusals: evidence
// that grows too old during the decision grounds nothing, and only a request
// that passes every other check is told that a new round is wanted.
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
		return Grant{}, &errs.Detail{Err: ErrSVIDAttestationRequired, Detail: "the attestation result and the log value come together"}
	}

	if g.results == nil || g.releases == nil {
		return Grant{}, &errs.Detail{Err: ErrAppraisalUnavailable, Detail: "no store of attestation results or of signed sets is configured"}
	}
	res, err := g.currentResult(ctx, time.Now().Add(decisionLimit), req)
	if err != nil {
		return Grant{}, err
	}
	if err := checkStanding(res, g.now()); err != nil {
		return Grant{}, err
	}
	entry, err := g.checkValue(ctx, req, res.LogEntries)
	if err != nil {
		return Grant{}, err
	}

	// The signed sets took their time: only the result as it is now counts.
	// That read took its time too, so the set that approved the entry is asked
	// again, the result is read around that answer, and the set is asked around
	// that read. The evidence is built before the next store call, which may reuse
	// the memory of res.
	closing := time.Now().Add(decisionLimit)
	res, err = g.currentResult(ctx, closing, req)
	if err != nil {
		return Grant{}, err
	}
	ev, evidenceErr := evidenceOf(res)
	last, valueErr := res, logValueAbsent(req)
	if slices.ContainsFunc(res.LogEntries, entry.sameAs) {
		last, valueErr, err = g.confirm(ctx, closing, req, entry)
		if err != nil {
			return Grant{}, err
		}
	}
	if evidenceErr == nil {
		evidenceErr = checkUnchanged(ev, res, last)
	}
	if valueErr == nil && evidenceErr == nil {
		signed, err := g.signed(ctx, closing, req, entry)
		if err != nil {
			return Grant{}, err
		}
		if !signed {
			valueErr = releaseNotSigned(req)
		}
	}

	// Every answer came in time, and nothing that takes time follows this reading.
	// The standing depends on the clock and is reported before the findings above,
	// so those waited for it. It must have held in both of the reads the grant rests
	// on.
	now := g.now()
	if err := checkStanding(res, now); err != nil {
		return Grant{}, err
	}
	if err := checkStanding(last, now); err != nil {
		return Grant{}, err
	}
	if valueErr != nil {
		return Grant{}, valueErr
	}
	if evidenceErr != nil {
		return Grant{}, evidenceErr
	}
	if err := checkAge(last, lifetime, now); err != nil {
		return Grant{}, err
	}
	return Grant{Lifetime: lifetime, Evidence: ev}, nil
}

// confirm asks the signed set that approved entry about it again and then reads
// the result again. finding is the refusal of the log value, nil when the
// set still lists it and the result read last still holds the entry; err is
// that of a store that cannot be read or of a result that is no longer the
// caller's current one. A set that could not be read is reported as that whatever
// the read of the result says: an outage is no refusal, and the first one is the
// one reported. Both stores answer by the time limit.
func (g *Gate) confirm(ctx context.Context, limit time.Time, req Request, entry LogEntry) (last Result, finding, err error) {
	signed, storeErr := g.signed(ctx, limit, req, entry)
	last, err = g.currentResult(ctx, limit, req)
	switch {
	case storeErr != nil:
		return Result{}, nil, storeErr
	case err != nil:
		return Result{}, nil, err
	case !slices.ContainsFunc(last.LogEntries, entry.sameAs):
		return last, logValueAbsent(req), nil
	case !signed:
		return last, releaseNotSigned(req), nil
	}
	return last, nil, nil
}

// checkUnchanged refuses a last result that no longer says what the grant would
// rest on: the evidence ev, which was built from the result res, and the standing
// and times of res. The registers are compared with ev, for the store may have reused the
// memory of res since.
func checkUnchanged(ev *ca.AttestationEvidence, res, last Result) error {
	if ev.VerdictID == last.ID && ev.PCRDigestAlgorithm == last.LogRegisters.Algorithm &&
		bytes.Equal(ev.PCRDigest, last.LogRegisters.Digest) && ev.AttestedAt.Equal(last.AppraisedAt) &&
		res.Affirming == last.Affirming && res.EvidenceAt.Equal(last.EvidenceAt) && res.ValidUntil.Equal(last.ValidUntil) {
		return nil
	}
	return &errs.Detail{Err: ErrSVIDAttestationNotAffirming, Detail: "result " + last.ID + ": changed during the decision"}
}

// ended returns why an answer given under call, which is derived from the caller's
// own context, is not used: the cause of a context that is cancelled or past its
// deadline, nil while the answer is in time. The caller's context is asked itself
// and first, because its end may reach call late. The deadline is compared here
// too, because the context's own timer may fire late.
func ended(caller, call context.Context) error {
	for _, ctx := range []context.Context{caller, call} {
		if ctx.Err() != nil {
			return context.Cause(ctx)
		}
	}
	if deadline, ok := call.Deadline(); ok && !time.Now().Before(deadline) {
		return context.DeadlineExceeded
	}
	return nil
}

// currentResult reads the result the request names and refuses one that is
// not the caller's current one. ctx is the caller's own context. An answer that
// comes after it has ended, or not before limit, says neither.
func (g *Gate) currentResult(ctx context.Context, limit time.Time, req Request) (Result, error) {
	call, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	res, err := g.results.Result(call, req.Caller, req.ResultID)
	if cause := ended(ctx, call); cause != nil {
		return Result{}, &errs.Joined{Lead: ErrAppraisalUnavailable, Detail: "result " + req.ResultID, Cause: cause}
	}
	if err != nil && !errors.Is(err, ErrResultNotFound) {
		return Result{}, &errs.Joined{Lead: ErrAppraisalUnavailable, Detail: "result " + req.ResultID, Cause: err}
	}
	if err != nil || req.Caller == "" || res.Node != req.Caller || res.ID != req.ResultID {
		// One answer, without the store's error: it must not say whether
		// another node holds a result of this identifier.
		return Result{}, &errs.Detail{Err: ErrSVIDAttestationNotAffirming, Detail: "the caller has no result " + req.ResultID}
	}
	return res, nil
}

// sameAs reports whether other is the entry e: the same value on the same
// register under the same set, judged the same by the Verifier.
func (e LogEntry) sameAs(other LogEntry) bool {
	return e.PCR == other.PCR && e.Bank == other.Bank && bytes.Equal(e.Value, other.Value) &&
		e.SetOwner == other.SetOwner && e.SetName == other.SetName &&
		e.Proven == other.Proven && e.Listed == other.Listed
}

// logValueAbsent is the refusal of a log value that is not a proven and listed
// entry of the result's log.
func logValueAbsent(req Request) error {
	return &errs.Detail{Err: ErrSVIDLogValueAbsent, Detail: "result " + req.ResultID}
}

// checkStanding refuses a result of the caller that may not ground a
// certificate of any lifetime at now, however recent its evidence is. Its age
// is left to checkAge.
func checkStanding(res Result, now time.Time) error {
	refuse := func(reason string) error {
		return &errs.Detail{Err: ErrSVIDAttestationNotAffirming, Detail: "result " + res.ID + ": " + reason}
	}
	switch {
	case !res.Affirming:
		return refuse("not affirming")
	case res.AppraisedAt.IsZero() || res.AppraisedAt.After(now):
		return refuse("appraisal time missing or in the future")
	case res.EvidenceAt.IsZero() || res.EvidenceAt.After(now):
		return refuse("evidence time missing or in the future")
	case res.ValidUntil.IsZero():
		return refuse("no end of its validity")
	}
	return nil
}

// checkAge refuses a result past its validity at now or from evidence too old
// then for a certificate of this lifetime. The evidence may be no older than half of the
// lifetime: a renewal is due then, so no evidence grounds both a certificate
// and its renewal.
func checkAge(res Result, lifetime time.Duration, now time.Time) error {
	if !now.Before(res.ValidUntil) || now.Sub(res.EvidenceAt) > lifetime/2 {
		return &errs.Joined{Lead: ErrSVIDAttestationNotAffirming, Detail: "result " + res.ID, Cause: ErrSVIDEvidenceTooOld}
	}
	return nil
}

// checkValue refuses a log value that is not a proven and listed entry of
// the log, or that no set of the identity's tenant such an entry names
// lists for the service now. Several entries may hold one value, each under
// a set of its own; one that passes is enough and is returned, and each set is
// asked once. The entry returned shares no memory with log, which may be a
// buffer its store writes the next result into.
func (g *Gate) checkValue(ctx context.Context, req Request, log []LogEntry) (LogEntry, error) {
	type question struct {
		set, bank string
		pcr       int
	}
	found, asked := false, map[question]bool{}
	_, _, nameErr := ParseService(req.Service)
	for _, entry := range log {
		if !entry.Proven || !entry.Listed || !bytes.Equal(entry.Value, req.LogValue) {
			continue
		}
		found = true
		q := question{set: entry.SetName, bank: entry.Bank, pcr: entry.PCR}
		// A service name no set can hold is never asked about: an empty one
		// would match a set that names no service.
		if nameErr != nil || req.Tenant == "" || entry.SetOwner != req.Tenant || asked[q] {
			continue
		}
		asked[q] = true
		entry.Value = bytes.Clone(entry.Value)
		signed, err := g.signed(ctx, time.Now().Add(decisionLimit), req, entry)
		if err != nil {
			return LogEntry{}, err
		}
		if signed {
			return entry, nil
		}
	}
	if !found {
		return LogEntry{}, logValueAbsent(req)
	}
	return LogEntry{}, releaseNotSigned(req)
}

// signed asks the signed set entry names whether it lists the entry for the
// requested service now. ctx is the caller's own context. An answer that comes
// after it has ended, or not before limit, says neither.
func (g *Gate) signed(ctx context.Context, limit time.Time, req Request, entry LogEntry) (bool, error) {
	call, cancel := context.WithDeadline(ctx, limit)
	defer cancel()
	signed, err := g.releases.Signed(call, entry, req.Service)
	if cause := ended(ctx, call); cause != nil {
		err = cause
	}
	if err != nil {
		return false, &errs.Joined{Lead: ErrAppraisalUnavailable, Detail: "signed set for service " + req.Service, Cause: err}
	}
	return signed, nil
}

// releaseNotSigned is the refusal of a log value no signed set of the tenant
// lists for the service: the same words for a set of another tenant and for a
// set of this one that does not name the service.
func releaseNotSigned(req Request) error {
	return &errs.Detail{Err: ErrSVIDReleaseNotSigned, Detail: "service " + req.Service}
}

// evidenceOf builds the tp-attestationEvidence value of res and checks it
// encodes, so a grant always yields its extension. The value shares no memory
// with res, whose digest may be a buffer its store writes the next result into.
func evidenceOf(res Result) (*ca.AttestationEvidence, error) {
	ev := &ca.AttestationEvidence{
		VerdictID:          res.ID,
		PCRDigestAlgorithm: res.LogRegisters.Algorithm,
		PCRDigest:          bytes.Clone(res.LogRegisters.Digest),
		AttestedAt:         res.AppraisedAt,
	}
	if _, err := ca.CreateAttestationEvidenceExtension(*ev); err != nil {
		return nil, &errs.Joined{Lead: ErrSVIDAttestationNotAffirming, Detail: "result " + res.ID + " log registers", Cause: err}
	}
	return ev, nil
}
