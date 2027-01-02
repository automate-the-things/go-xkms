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

// Package keyrelease releases a key to a workload whose attestation meets
// the key's release condition (SPEC row attested-key-release, #2822;
// docs/attested-key-release/engineering.md).
//
// ReleaseKey takes the decision of section 7 in its order: the caller's
// permission, the key's release condition, the release nonce, the evidence
// format's class, the Verifier's appraisal, the binding of the nonce, the
// algorithm parameters and the recipient key, the class and TCB, the
// launch measurements, and the policy exceptions. The first failure ends
// the call with its section 10 error. A release wraps the key with HPKE
// (RFC 9180, base mode) to the recipient key, with an info that binds the
// suite, the attestation result and the key (section 8). Every release and
// refusal goes to an AuditSink naming the attestation result.
package keyrelease

import (
	"context"
	"crypto/ecdh"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/hpke"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"hash/maphash"
	"slices"
	"sync"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// Suite names an HPKE cipher suite a release is wrapped with, by its name
// in the cryptographic agility contract.
type Suite string

// SuiteDHKEMP256HKDFSHA256AES256GCM is HPKE base mode with
// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, by its suite
// name of the cryptographic agility contract (§1), the default of the key
// release wrap (§3).
const SuiteDHKEMP256HKDFSHA256AES256GCM Suite = "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"

// DefaultMaxEvidenceAge is the server's maximum evidence age when no
// WithMaxEvidenceAge is given; a condition with no age of its own uses it.
const DefaultMaxEvidenceAge = 5 * time.Minute

// VerdictReleased is the audit verdict of a release; a refusal's verdict
// is its section 10 error name.
const VerdictReleased = "released"

// verdictError is the audit verdict of a call that neither released nor
// refused: the nonce store failed, or a passed decision could not be
// wrapped.
const verdictError = "error"

// Appraisal is the Verifier's result for one workload's evidence. The
// caller adapts its appraisal result to it; ReleaseKey trusts only what an
// Appraisal reports, so an adapter must report the appraised evidence.
type Appraisal interface {
	// ResultID names the attestation result; the release info binds it.
	ResultID() string
	// Format is the evidence format appraised.
	Format() EvidenceFormat
	// Failure is nil only when the appraisal passed every check. Missing
	// or expired vendor collateral wraps ErrCollateralUnavailable; any
	// other failure, or an absent check, is any other error.
	Failure() error
	// ReferenceValues names the stored reference values the evidence was
	// appraised against.
	ReferenceValues() string
	// TCB is the trusted computing base the evidence reports, by
	// component; nil when the class reports none.
	TCB() keypolicy.TCB
	// KeyBinding is the value the evidence carries to bind the release:
	// the report data, which must equal BindingDigest of the request's
	// algorithm parameters, nonce and recipient key (section 3).
	KeyBinding() []byte
	// RootClass is the root class the appraisal established for the
	// attesting TPM (a claims.RootClass name), or "" when it cannot tell;
	// a result without a root class releases nothing.
	RootClass() string
	// VTPMBoundary is the boundary of a virtual TPM (a claims boundary
	// name), or "" for a TPM that is not virtual.
	VTPMBoundary() string
	// HostResult is the appraisal result of the host a virtual TPM runs on,
	// as the virtual TPM's signed result carries it, or nil when there is
	// none.
	HostResult() *HostAppraisal
	// LogReplayed is true only when the measurement log replays to the
	// register values in the evidence.
	LogReplayed() bool
	// LaunchEntries are the launch digests of the replayed measurement
	// log.
	LaunchEntries() [][]byte
	// LogFromBoot is true only when the measurement log starts at the
	// platform's boot, so it covers every exception since boot.
	LogFromBoot() bool
	// LogFormat is the format of the measurement log; only a format the
	// Registry records as holding policy exceptions shows their absence.
	LogFormat() LogFormat
	// PolicyExceptions lists the policy-exception entries the replayed
	// log records since boot.
	PolicyExceptions() []string
}

// HostAppraisal is the host's appraisal result that a virtual TPM's signed
// result carries. A hypervisor vTPM releases only when it is verified and
// affirming, names an approved host class and is rooted no lower than the
// host minimum.
type HostAppraisal struct {
	// ResultID names the host's appraisal result.
	ResultID string
	// Verified is true only when the host's appraisal passed every check.
	Verified bool
	// Affirming is true only when the host's result is in the affirming
	// tier: a verified result may still be a warning or contraindicated,
	// and such a host releases nothing.
	Affirming bool
	// HostClass is how the host protects guest memory (a claims host
	// class name).
	HostClass string
	// RootClass is the root class of the host's own TPM (a claims.RootClass
	// name).
	RootClass string
}

// Nonces consumes release nonces (section 3). ChallengeStore is one.
type Nonces interface {
	// Consume takes nonce for one release by caller of tenant's keyID and
	// returns when it was issued; an unknown, used, expired or differently
	// bound nonce wraps ErrReleaseNonceInvalid.
	Consume(tenant, caller, keyID string, nonce []byte) (time.Time, error)
}

// AuditEvent records one release decision.
type AuditEvent struct {
	// RecordVersion is the format version of the record (section 9).
	RecordVersion int
	Tenant        string
	Caller        string
	KeyID         string
	// KeyVersion is the version of the key the request carries.
	KeyVersion uint32
	ResultID   string
	Format     EvidenceFormat
	// PlatformClass is the class Format is registered under, "" when
	// this build registers none.
	PlatformClass string
	// ReferenceValues names the reference values the evidence was
	// appraised against.
	ReferenceValues string
	// Verdict is VerdictReleased, the refusal's section 10 error name, or
	// "error" for a nonce store failure or a release that could not be
	// wrapped.
	Verdict string
	At      time.Time
}

// AuditSink records release decisions.
type AuditSink interface {
	RecordRelease(ctx context.Context, ev AuditEvent) error
}

// Records stores keys' policy records: keypolicy.Store is one.
//
// CompareAndPut must be an atomic compare-and-swap of the whole record: it
// stores next only while every field of the stored record still equals
// expected, with no other writer in between, and reports swapped false,
// storing nothing, when another writer changed the record first. It alone
// keeps a key's usage limit, for releases of one Releaser as for those of
// every server sharing the store: no lock is held across a release, so with
// a CompareAndPut that reads and then writes, or compares only part of the
// record, concurrent releases go past MaxUsageCount. Load reads the stored
// record, so a release whose audit fails gives its use back to a record
// another writer changed meanwhile.
type Records interface {
	Load(ctx context.Context, tenant, backend, keyID string) (rec *keypolicy.Record, found bool, err error)
	CompareAndPut(ctx context.Context, tenant string, expected, next *keypolicy.Record) (swapped bool, err error)
}

// Request asks for the key Record describes, whose Material is the key
// to release, on Appraisal, the Verifier's result for the caller's
// evidence.
type Request struct {
	Record   *keypolicy.Record
	Material []byte
	// KeyVersion is the version of the key Material is; the audit record
	// names it.
	KeyVersion uint32
	// Tenant and Caller are the caller's authenticated tenant and identity.
	Tenant string
	Caller string
	// Nonce is the release nonce the caller was issued for this key.
	Nonce []byte
	// BindingHash names the hash of the binding digest; empty means
	// DefaultBindingHash.
	BindingHash string
	// Suites is the caller's ordered offer; empty means the default suite.
	Suites []Suite
	// RecipientPublicKey is the DER SubjectPublicKeyInfo the release is
	// wrapped to, of the type the chosen suite needs.
	RecipientPublicKey []byte
	Appraisal          Appraisal
}

// Release is a key wrapped to the attested workload. Ciphertext is the
// HPKE encapsulated key followed by the sealed key material; the workload
// opens it with hpke.Open and its private key, the suite and Info.
type Release struct {
	KeyID      string
	ResultID   string
	Suite      Suite
	Info       []byte
	Ciphertext []byte
}

// auditRecordVersion is the format version of an AuditEvent (section 9).
const auditRecordVersion = 1

// releaseLockStripes is the number of locks a Releaser spreads the policy
// records of its callers over, by tenant and key.
const releaseLockStripes = 64

// Releaser decides releases. It is safe for concurrent use, also by calls
// that share a Request.Record: each decides on its own copy of the record,
// and the guarded write of its use, over the record it decided on, keeps a
// key's usage limit whichever Releaser or server takes the other release.
type Releaser struct {
	registry *format.Registry
	nonces   Nonces
	records  Records
	audit    AuditSink
	now      func() time.Time
	maxAge   time.Duration
	suites   cryptoagility.Set
	hashes   cryptoagility.Set

	// locks guard the callers' records, which releases of one key may
	// share. A lock is held only to copy a record or to count a use on it,
	// never across a call to the nonce store, the record store or the
	// audit sink.
	seed  maphash.Seed
	locks [releaseLockStripes]sync.Mutex
}

// lock takes the lock of the callers' records of tenant's key keyID and
// returns its unlock.
func (r *Releaser) lock(tenant, keyID string) (unlock func()) {
	var h maphash.Hash
	h.SetSeed(r.seed)
	_, _ = h.WriteString(tenant)
	_ = h.WriteByte(0)
	_, _ = h.WriteString(keyID)
	mu := &r.locks[h.Sum64()%releaseLockStripes]
	mu.Lock()
	return mu.Unlock
}

// Option configures a Releaser.
type Option func(*Releaser)

// WithClock sets the clock evidence age is measured against.
func WithClock(now func() time.Time) Option {
	return func(r *Releaser) {
		if now != nil {
			r.now = now
		}
	}
}

// WithMaxEvidenceAge sets the server's maximum evidence age, which applies
// to a condition with no age of its own. A non-positive d is ignored.
func WithMaxEvidenceAge(d time.Duration) Option {
	return func(r *Releaser) {
		if d > 0 {
			r.maxAge = d
		}
	}
}

// WithAllowed sets the allowed sets of the cryptographic agility contract
// for the key release wrap (suites) and the evidence binding digest
// (hashes). Only names this build implements are ever used; a nil set
// keeps the use's defaults.
func WithAllowed(suites, hashes cryptoagility.Set) Option {
	return func(r *Releaser) {
		if suites != nil {
			r.suites = suites
		}
		if hashes != nil {
			r.hashes = hashes
		}
	}
}

// NewReleaser returns a Releaser judging formats by registry, consuming
// nonces from nonces, counting each release through records and recording
// every decision to audit. A key is released only on evidence of a format
// whose entry in registry is declared a release target, and never on one of
// the class "trustzone", so registry may be the build's one registry. The
// CompareAndPut of records must be an atomic compare-and-swap of the whole
// record, as Records states: the Releaser has no other guard of a key's usage
// limit and cannot tell a store that breaks this from one that keeps it. The
// allowed sets default to the contract's defaults for the key release wrap
// and the evidence binding digest.
func NewReleaser(registry *format.Registry, nonces Nonces, records Records, audit AuditSink, opts ...Option) (*Releaser, error) {
	switch {
	case registry == nil:
		return nil, ErrNilRegistry
	case nonces == nil:
		return nil, ErrNilNonces
	case records == nil:
		return nil, ErrNilRecords
	case audit == nil:
		return nil, ErrNilAuditSink
	}
	r := &Releaser{
		registry: registry,
		nonces:   nonces,
		records:  records,
		audit:    audit,
		now:      time.Now,
		maxAge:   DefaultMaxEvidenceAge,
		suites:   cryptoagility.NewSet(cryptoagility.UseKeyReleaseWrap.Defaults()...),
		hashes:   cryptoagility.NewSet(cryptoagility.UseEvidenceBindingDigest.Defaults()...),
		seed:     maphash.MakeSeed(),
	}
	for _, opt := range opts {
		opt(r)
	}
	return r, nil
}

// ReleaseKey releases req.Material wrapped to req.RecipientPublicKey when
// the decision of section 7 passes. A refusal returns a *RefusalError
// wrapping its section 10 error and no Release. Every call that reaches the
// decision is recorded to the audit sink once, a nonce store failure or a
// release that could not be wrapped under the verdict "error", and returns
// no Release unless it released; a release the sink cannot record is
// withheld with an *AuditError. A release stores one use of the key in the
// policy record store, by a guarded write of req.Record, and then counts
// it on req.Record, so req.Record is the stored record again: the caller
// does not store it.
func (r *Releaser) ReleaseKey(ctx context.Context, req Request) (*Release, error) {
	switch {
	case req.Record == nil:
		return nil, ErrNilRecord
	case req.Appraisal == nil:
		return nil, ErrNilAppraisal
	case len(req.Material) == 0:
		return nil, ErrNoMaterial
	}
	// The decision is taken on a copy of the record as it is now, with no
	// lock held, so a slow nonce or record store delays no other release.
	// The nonce is consumed before the use is stored, and the use is stored
	// before the key leaves; the guarded write that stores it refuses a
	// release whose record another one, here or on another server, changed
	// since the copy.
	callers := req.Record
	unlock := r.lock(req.Tenant, callers.KeyID)
	req.Record = callers.Clone()
	unlock()
	ev, rel, next, err := r.decide(ctx, req)
	if err != nil {
		if aerr := r.audit.RecordRelease(ctx, ev); aerr != nil {
			return nil, errors.Join(err, &AuditError{Err: aerr})
		}
		return nil, err
	}
	if err := r.audit.RecordRelease(ctx, ev); err != nil {
		// A release that cannot be audited releases nothing, so it gives
		// back the use it stored.
		// The give-back runs on a context the request's cancellation does
		// not reach, so an audit that failed on it still returns the use.
		aerr := &AuditError{Err: err}
		gctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), giveBackTimeout)
		defer cancel()
		if rerr := r.giveBack(gctx, req, next); rerr != nil {
			return nil, errors.Join(aerr, fmt.Errorf("keyrelease: restore use of key %q: %w", req.Record.KeyID, rerr))
		}
		return nil, aerr
	}
	// The caller's record is now the one stored.
	defer r.lock(req.Tenant, callers.KeyID)()
	callers.UseMetered(keypolicy.OpReleaseKey, false, 0, ev.At)
	return rel, nil
}

// decide takes the decision of section 7 for req, wraps the release and
// stores its use. It returns the audit event of the call, with its verdict,
// and on a release the Release and the record stored with the use (next).
// req.Record is a copy of the caller's, which decide does not change. A
// call that releases nothing returns its error.
func (r *Releaser) decide(ctx context.Context, req Request) (ev AuditEvent, rel *Release, next *keypolicy.Record, err error) {
	now := r.now()
	a := req.Appraisal
	class, _ := r.registry.Class(a.Format())
	ev = AuditEvent{
		RecordVersion: auditRecordVersion,
		Tenant:        req.Tenant, Caller: req.Caller,
		KeyID: req.Record.KeyID, KeyVersion: req.KeyVersion,
		ResultID: a.ResultID(), Format: a.Format(), PlatformClass: class,
		ReferenceValues: a.ReferenceValues(), At: now,
	}
	fail := func(verdict string, err error) (AuditEvent, *Release, *keypolicy.Record, error) {
		ev.Verdict = verdict
		return ev, nil, nil, err
	}

	d, err := r.judge(req, now)
	if err != nil {
		var refusal *RefusalError
		if !errors.As(err, &refusal) {
			return fail(verdictError, err)
		}
		refusal.KeyID, refusal.ResultID = ev.KeyID, ev.ResultID
		return fail(ErrorName(refusal.Err), refusal)
	}

	// A decision that passed but could not be wrapped releases nothing,
	// and is audited as an error.
	rel, err = seal(d, req.Record.KeyID, ev.ResultID, req.Material)
	if err != nil {
		return fail(verdictError, err)
	}
	// A release counts as one use of the key (section 5). The use is stored
	// with a guarded write of the record the decision read before any key
	// leaves: a record changed since (a concurrent release that spent the
	// last use, a disable, a policy change) releases nothing.
	next = req.Record.Clone()
	next.UseMetered(keypolicy.OpReleaseKey, false, 0, now)
	swapped, err := r.records.CompareAndPut(ctx, req.Tenant, req.Record, next)
	if err != nil {
		return fail(verdictError, fmt.Errorf("keyrelease: count release of key %q: %w", req.Record.KeyID, err))
	}
	if !swapped {
		refusal := &RefusalError{
			Err: ErrReleaseNotPermitted, Detail: "key policy record changed during release",
			KeyID: ev.KeyID, ResultID: ev.ResultID,
		}
		return fail(ErrorName(ErrReleaseNotPermitted), refusal)
	}
	ev.Verdict = VerdictReleased
	return ev, rel, next, nil
}

// giveBackTimeout bounds the give-back of a release whose audit failed.
const giveBackTimeout = 30 * time.Second

// giveBackRetry is the first wait before giveBack retries a record store
// that failed; each retry doubles it, up to giveBackMaxRetry.
const (
	giveBackRetry    = 10 * time.Millisecond
	giveBackMaxRetry = time.Second
)

// giveBack takes back the release use stored as counted. While the stored
// record is still counted it restores req.Record, the record read before;
// once another writer has changed it, it takes one release use off the
// record stored now, retrying while writers race it. A record store
// failure is retried until ctx ends, so a store outage shorter than that
// does not keep the use. A record deleted, replaced by a key created
// again under the same ID, or no longer counting a release, has no use to
// give back.
func (r *Releaser) giveBack(ctx context.Context, req Request, counted *keypolicy.Record) error {
	expected, restored := counted, req.Record
	wait := giveBackRetry
	for {
		if err := ctx.Err(); err != nil {
			return err
		}
		swapped, err := r.records.CompareAndPut(ctx, req.Tenant, expected, restored)
		if err == nil && swapped {
			return nil
		}
		if err == nil {
			var cur *keypolicy.Record
			var found bool
			if cur, found, err = r.records.Load(ctx, req.Tenant, req.Record.Backend, req.Record.KeyID); err == nil {
				if !found || replaced(cur, counted) || cur.Usage.Uses == 0 || cur.OperationCounts[keypolicy.OpReleaseKey] == 0 {
					return nil
				}
				expected, restored = cur, takeBack(cur, counted.Policy)
				continue
			}
		}
		timer := time.NewTimer(wait)
		select {
		case <-ctx.Done():
			timer.Stop()
			return errors.Join(err, ctx.Err())
		case <-timer.C:
		}
		wait = min(2*wait, giveBackMaxRetry)
	}
}

// replaced reports whether cur is the record of a key created again under
// the ID of the key counted was stored for: it was created at another
// time, or carries a policy version older than the one counted.
func replaced(cur, counted *keypolicy.Record) bool {
	if cur.CreatedAt != counted.CreatedAt {
		return true
	}
	return counted.Policy != nil && (cur.Policy == nil || cur.Policy.Version < counted.Policy.Version)
}

// takeBack returns cur with one release use taken off. The base of the
// usage limit cur enforces is lowered with it unless that base predates
// the use: the limit at, the policy the use was counted under, enforced
// had its base before the use, and a limited policy that replaced it
// keeps that base. A limit set on an unlimited policy since took its base
// from a count that held the use, whichever other uses were given back
// meanwhile.
func takeBack(cur *keypolicy.Record, at *keypolicy.Policy) *keypolicy.Record {
	next := cur.Clone()
	next.Usage.Uses--
	if p := next.Policy; p != nil && p.MaxUsageCount > 0 && p.UsesBase > 0 && !basePredates(p, at) {
		p.UsesBase--
	}
	if next.OperationCounts[keypolicy.OpReleaseKey]--; next.OperationCounts[keypolicy.OpReleaseKey] == 0 {
		delete(next.OperationCounts, keypolicy.OpReleaseKey)
	}
	return next
}

// basePredates reports whether the base of p's limit was taken before the
// use counted under at: at was limited, and p's base is no later than at's,
// as the base a limited policy keeps when another replaces it.
func basePredates(p, at *keypolicy.Policy) bool {
	return at != nil && at.MaxUsageCount > 0 && p.UsesBase <= at.UsesBase
}

// decision is what a passed judgement seals with.
type decision struct {
	suite Suite
	pub   hpke.PublicKey
}

func refuse(err error, detail string) error {
	return &RefusalError{Err: err, Detail: detail}
}

// judge takes the steps of section 7 in order and returns the first
// refusal, or the suite and recipient key a release is sealed with. A
// nonce store failure that is not a refusal is returned as is.
func (r *Releaser) judge(req Request, now time.Time) (decision, error) {
	rec, a := req.Record, req.Appraisal

	// 1. The caller is authenticated, and the key's policy allows it the
	// release_key operation.
	if req.Caller == "" {
		return decision{}, refuse(ErrReleaseNotPermitted, "caller not authenticated")
	}
	if err := rec.CheckMetered(req.Caller, keypolicy.OpReleaseKey, false, 0, now); err != nil {
		return decision{}, refuse(ErrReleaseNotPermitted, "policy does not permit release_key")
	}

	// 2. The key has a release condition.
	if rec.Policy == nil || rec.Policy.Release == nil {
		return decision{}, refuse(ErrNoReleasePolicy, "")
	}
	cond := rec.Policy.Release
	if err := cond.Validate(); err != nil {
		return decision{}, refuse(ErrNoReleasePolicy, "release condition is not valid")
	}

	// 3. The nonce was issued to this caller for this key, is unused and
	// unexpired; it is consumed now. Evidence age runs from its issue to
	// the clock read once it is consumed, so a slow nonce store does not
	// stretch the window.
	issued, err := r.nonces.Consume(req.Tenant, req.Caller, rec.KeyID, req.Nonce)
	if err != nil {
		if errors.Is(err, ErrReleaseNonceInvalid) {
			return decision{}, refuse(ErrReleaseNonceInvalid, "")
		}
		return decision{}, fmt.Errorf("keyrelease: consume release nonce for key %q: %w", rec.KeyID, err)
	}
	maxAge := cond.MaxEvidenceAge()
	if maxAge == 0 {
		maxAge = r.maxAge
	}
	// An issue time that is unset or after the clock read now cannot bound
	// the evidence's age.
	consumed := r.now()
	if issued.IsZero() || issued.After(consumed) || consumed.Sub(issued) > maxAge {
		return decision{}, refuse(ErrEvidenceStale, "")
	}

	// 4. The evidence format is one this build verifies and declares a
	// release target, and its class is not one the contract excludes.
	class, ok := releaseFormatClass(r.registry, a.Format())
	if !ok {
		return decision{}, refuse(ErrReleaseClassUnsupported, string(a.Format()))
	}

	// 5. The appraisal passed every check, against reference values the
	// condition names.
	if err := a.Failure(); err != nil {
		if errors.Is(err, ErrCollateralUnavailable) {
			return decision{}, refuse(ErrCollateralUnavailable, "")
		}
		return decision{}, refuse(ErrEvidenceRefused, "appraisal")
	}
	if a.ResultID() == "" {
		return decision{}, refuse(ErrEvidenceRefused, "result identifier")
	}
	if detail := judgeHostResult(a); detail != "" {
		return decision{}, refuse(ErrEvidenceRefused, detail)
	}
	if !slices.Contains(cond.ReferenceValues, a.ReferenceValues()) {
		return decision{}, refuse(ErrEvidenceRefused, "reference values")
	}

	// 6. The binding hash and a suite of the offer are allowed, and the
	// evidence binds the nonce, the algorithm parameters and the
	// recipient key.
	d, err := r.negotiate(req)
	if err != nil {
		return decision{}, err
	}
	hash := req.BindingHash
	if hash == "" {
		hash = DefaultBindingHash
	}
	want, err := bindingWant(a, Params{BindingHash: hash, Suites: req.Suites}, req.Nonce, req.RecipientPublicKey)
	if err != nil {
		return decision{}, refuse(ErrEvidenceNotBound, err.Error())
	}
	if subtle.ConstantTimeCompare(want, a.KeyBinding()) != 1 {
		return decision{}, refuse(ErrEvidenceNotBound, "")
	}

	// 7. The platform class is allowed, its root class and vTPM boundary
	// meet the condition, then its TCB meets the floor.
	if !slices.Contains(cond.PlatformClasses, class) {
		return decision{}, refuse(ErrReleaseClassRefused, "platform class")
	}
	if err := judgeRootClass(cond, a); err != nil {
		return decision{}, err
	}
	if floor, ok := cond.MinTCB[class]; ok && !a.TCB().Meets(floor) {
		return decision{}, refuse(ErrReleaseClassRefused, "TCB")
	}

	// 8. With launch measurements, the log replays and holds each one.
	if len(cond.LaunchMeasurements) > 0 {
		if !a.LogReplayed() {
			return decision{}, refuse(ErrLaunchMeasurementAbsent, "log does not replay")
		}
		entries := a.LaunchEntries()
		for i, want := range cond.LaunchMeasurements {
			if !slices.ContainsFunc(entries, func(e []byte) bool { return subtle.ConstantTimeCompare(e, want) == 1 }) {
				return decision{}, refuse(ErrLaunchMeasurementAbsent, fmt.Sprintf("launch measurement %d", i))
			}
		}
	}

	// 9. The log holds no policy exception since boot; no field of the
	// condition turns this off. An empty list is proof only from a log that
	// replays, starts at boot and is in a format registered as one that
	// starts at boot and records policy exceptions; any other log is
	// refused.
	switch {
	case !a.LogReplayed():
		return decision{}, refuse(ErrPolicyExceptionPresent, "log does not replay")
	case !a.LogFromBoot():
		return decision{}, refuse(ErrPolicyExceptionPresent, "log does not start at boot")
	case !r.registry.StartsAtBoot(a.LogFormat()):
		return decision{}, refuse(ErrPolicyExceptionPresent, "log format does not start at boot")
	case !r.registry.RecordsExceptions(a.LogFormat()):
		return decision{}, refuse(ErrPolicyExceptionPresent, "log format does not record exceptions")
	case len(a.PolicyExceptions()) > 0:
		return decision{}, refuse(ErrPolicyExceptionPresent, "")
	}
	return d, nil
}

// classTrustZone is the platform class whose devices only enrol and are
// appraised: the contract excludes it from release
// (docs/attested-key-release/engineering.md section 2).
const classTrustZone = "trustzone"

// releaseFormatClass returns the platform class of name when the Releaser's
// registry declares that format a release target, which its entry can only do
// with a verifier. A format of the class "trustzone" is never one, whatever
// its entry declares. Neither a verifier nor the class says so by itself: the
// dice format has a verifier and only enrols devices, and a measurement log
// format is registered under the class of the registers it replays to
// (xkms-launch-log under "tpm"), so a log never stands in for evidence.
func releaseFormatClass(registry *format.Registry, name EvidenceFormat) (string, bool) {
	entry, err := registry.Lookup(name)
	if err != nil || !entry.ReleaseTarget || entry.Class == classTrustZone {
		return "", false
	}
	return entry.Class, true
}

// judgeRootClass checks the result's root class against the condition's
// minimum and, for a virtual TPM, its boundary against the accepted ones.
// An empty minimum is platform-rooted, never virtual.
func judgeRootClass(cond *keypolicy.ReleaseCondition, a Appraisal) error {
	root := claims.RootClass(a.RootClass())
	if root == "" {
		return refuse(ErrReleaseClassRefused, "root-class-missing")
	}
	minimum := cond.EffectiveMinRootClass()
	if !root.AtLeast(minimum) {
		return refuse(ErrReleaseClassRefused, fmt.Sprintf("root-class-below-minimum: %s below %s", root, minimum))
	}
	if root == claims.RootVirtual && !slices.Contains(cond.VTPMBoundaries, a.VTPMBoundary()) {
		return refuse(ErrReleaseClassRefused, "vtpm-boundary-not-allowed: "+a.VTPMBoundary())
	}
	if hostVirtual(a) {
		return judgeHostRootClass(minimum, a.HostResult())
	}
	return nil
}

// hostVirtual reports whether a is a virtual TPM behind the hypervisor,
// whose release judges its host's result too: such a vTPM is only as good
// as its host.
func hostVirtual(a Appraisal) bool {
	return claims.RootClass(a.RootClass()) == claims.RootVirtual && a.VTPMBoundary() == claims.BoundaryHypervisor
}

// judgeHostResult judges the host result of a hypervisor vTPM at step 5,
// failing closed: the result must be present, verified and affirming, and
// name an approved host class. It returns the failing check, or "" when
// the host passes or a is not a hypervisor vTPM. The host's root class is
// judged with the class policy at step 7 (judgeHostRootClass).
func judgeHostResult(a Appraisal) string {
	if !hostVirtual(a) {
		return ""
	}
	host := a.HostResult()
	if host == nil || host.ResultID == "" {
		return "hypervisor vTPM without a host result"
	}
	if !host.Verified {
		return fmt.Sprintf("host result %s not verified", host.ResultID)
	}
	if !host.Affirming {
		return fmt.Sprintf("host result %s not affirming", host.ResultID)
	}
	if !claims.ValidHostClass(host.HostClass) {
		return fmt.Sprintf("host result %s: unknown host class %q", host.ResultID, host.HostClass)
	}
	return ""
}

// judgeHostRootClass judges the root class of a hypervisor vTPM's host: it
// is rooted no lower than the condition's minimum, and never lower than
// platform-rooted, since a host is never virtual. judgeHostResult has
// already refused an absent host result.
func judgeHostRootClass(minimum claims.RootClass, host *HostAppraisal) error {
	if host == nil {
		return refuse(ErrEvidenceRefused, "hypervisor vTPM without a host result")
	}
	if !minimum.AtLeast(claims.RootPlatformRooted) {
		minimum = claims.RootPlatformRooted
	}
	root := claims.RootClass(host.RootClass)
	if root == "" {
		return refuse(ErrReleaseClassRefused, fmt.Sprintf("root-class-missing: host result %s", host.ResultID))
	}
	if !root.AtLeast(minimum) {
		return refuse(ErrReleaseClassRefused, fmt.Sprintf("root-class-below-minimum: host result %s: %s below %s", host.ResultID, root, minimum))
	}
	return nil
}

// vtpmBound is implemented by the appraisal of confidential-VM evidence in
// its bound-vTPM form (contract §3): the report data binds a vTPM
// attestation key, and that key certifies the recipient key as a TPM's
// attestation key does. VTPMAttestationKey returns the DER
// SubjectPublicKeyInfo of that attestation key, as the Verifier found the
// chain, or nil when the evidence carries no bound vTPM. VTPMKeyBinding
// returns the SHA-512 digest of the recipient key (its DER
// SubjectPublicKeyInfo) that attestation key certified, as the Verifier
// checked the certification, or nil when none was checked.
type vtpmBound interface {
	VTPMAttestationKey() []byte
	VTPMKeyBinding() []byte
}

// bindingWant returns the report data the evidence must carry: the
// VTPMBindingDigest of the vTPM attestation key when the appraisal
// established a bound vTPM, otherwise the BindingDigest of the recipient
// key. A bound vTPM releases only to the recipient key its attestation key
// certified: any other key, or no certification, is an error.
func bindingWant(a Appraisal, params Params, nonce, recipient []byte) ([]byte, error) {
	if v, ok := a.(vtpmBound); ok {
		if ak := v.VTPMAttestationKey(); len(ak) > 0 {
			sum := sha512.Sum512(recipient)
			if subtle.ConstantTimeCompare(sum[:], v.VTPMKeyBinding()) != 1 {
				return nil, errors.New("the vTPM attestation key did not certify the recipient key")
			}
			d, err := VTPMBindingDigest(params, nonce, ak)
			if err != nil {
				return nil, errors.New("binding digest")
			}
			return d, nil
		}
	}
	d, err := BindingDigest(params, nonce, recipient)
	if err != nil {
		return nil, errors.New("binding digest")
	}
	return d, nil
}

// negotiate checks the binding hash, chooses the first offered suite in
// the allowed set this build seals, and parses the recipient key for it.
func (r *Releaser) negotiate(req Request) (decision, error) {
	hash := req.BindingHash
	if hash == "" {
		hash = DefaultBindingHash
	}
	if _, ok := bindingHashes[hash]; !ok || !r.hashes.Contains(cryptoagility.Name(hash)) {
		return decision{}, refuse(ErrNoAllowedAlgorithm, "binding hash")
	}
	offer := req.Suites
	if len(offer) == 0 {
		offer = []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}
	}
	allowed := make(cryptoagility.Set)
	for name := range r.suites {
		if _, ok := sealers[Suite(name)]; ok {
			allowed[name] = struct{}{}
		}
	}
	names := make([]cryptoagility.Name, len(offer))
	for i, s := range offer {
		names[i] = cryptoagility.Name(s)
	}
	chosen, err := cryptoagility.Negotiate(names, allowed)
	if err != nil {
		return decision{}, refuse(ErrNoAllowedAlgorithm, "suite")
	}
	suite := Suite(chosen)
	pub, err := sealers[suite].publicKey(req.RecipientPublicKey)
	if err != nil {
		return decision{}, refuse(ErrNoAllowedAlgorithm, "recipient key is not of the suite's type")
	}
	return decision{suite: suite, pub: pub}, nil
}

// sealer is one HPKE suite this build seals with.
type sealer struct {
	publicKey func(spki []byte) (hpke.PublicKey, error)
	kdf       hpke.KDF
	aead      hpke.AEAD
}

// sealers are the suites this build seals with, by name.
var sealers = map[Suite]sealer{
	SuiteDHKEMP256HKDFSHA256AES256GCM: {publicKey: p256PublicKey, kdf: hpke.HKDFSHA256(), aead: hpke.AES256GCM()},
}

// p256PublicKey parses spki as a P-256 public key for DHKEM(P-256).
func p256PublicKey(spki []byte) (hpke.PublicKey, error) {
	parsed, err := x509.ParsePKIXPublicKey(spki)
	if err != nil {
		return nil, err
	}
	var pub *ecdh.PublicKey
	switch k := parsed.(type) {
	case *ecdsa.PublicKey:
		if k.Curve != elliptic.P256() {
			return nil, errors.New("not a P-256 key")
		}
		if pub, err = k.ECDH(); err != nil {
			return nil, err
		}
	case *ecdh.PublicKey:
		if k.Curve() != ecdh.P256() {
			return nil, errors.New("not a P-256 key")
		}
		pub = k
	default:
		return nil, errors.New("not an elliptic-curve key")
	}
	return hpke.NewDHKEMPublicKey(pub)
}

func seal(d decision, keyID, resultID string, material []byte) (*Release, error) {
	info, err := Info(d.suite, resultID, keyID)
	if err != nil {
		return nil, err
	}
	s := sealers[d.suite]
	ct, err := hpke.Seal(d.pub, s.kdf, s.aead, info, material)
	if err != nil {
		return nil, fmt.Errorf("keyrelease: hpke seal: %w", err)
	}
	return &Release{
		KeyID:      keyID,
		ResultID:   resultID,
		Suite:      d.suite,
		Info:       info,
		Ciphertext: ct,
	}, nil
}
