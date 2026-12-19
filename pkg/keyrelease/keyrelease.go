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
// the key's release condition (SPEC row attested-key-release, #2822).
//
// ReleaseKey judges an Appraisal, the Verifier's result for the workload's
// evidence, against the keypolicy.ReleaseCondition stored on the key's
// policy. A release wraps the key with HPKE (RFC 9180)
// DHKEM(P-256)/HKDF-SHA-256/AES-256-GCM, from the Go standard library only,
// to the public key the evidence binds by its SHA-512 digest. Every release
// and refusal goes to an AuditSink naming the attestation result.
package keyrelease

import (
	"bytes"
	"context"
	"crypto/ecdh"
	"crypto/hpke"
	"crypto/sha512"
	"crypto/subtle"
	"crypto/x509"
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/cryptoagility"
	"github.com/jeremyhahn/go-xkms/pkg/enclaveprovider/confidentialvm"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// Suite names an HPKE cipher suite a release is wrapped with.
type Suite string

// SuiteDHKEMP256HKDFSHA256AES256GCM is HPKE base mode with
// DHKEM(P-256, HKDF-SHA256), HKDF-SHA256 and AES-256-GCM, by its suite
// name of the cryptographic agility contract (§1), the default of the key
// release wrap (§3).
const SuiteDHKEMP256HKDFSHA256AES256GCM Suite = "DHKEM-P-256/HKDF-SHA-256/AES-256-GCM"

// infoLabel prefixes the HPKE info of every release, so a ciphertext is
// bound to this protocol and to the released key's ID.
const infoLabel = "go-xkms attested-key-release v1"

// Appraisal is the Verifier's result for one workload's evidence. The
// caller adapts its appraisal result to it; ReleaseKey trusts only what an
// Appraisal reports, so an adapter must report the appraised evidence.
type Appraisal interface {
	// ResultID names the attestation result, for audit.
	ResultID() string
	// Format is the evidence format appraised.
	Format() EvidenceFormat
	// Verified is true only when the appraisal passed every check.
	Verified() bool
	// ReferenceValues names the stored reference values the evidence was
	// appraised against.
	ReferenceValues() string
	// Measurements are the launch measurements the evidence reports, by
	// name.
	Measurements() map[string][]byte
	// PolicyExceptions lists the policy exceptions the appraised
	// measurement log records; any one refuses a release.
	PolicyExceptions() []string
	// EvidenceTime is when the evidence was produced, or the zero time
	// when the evidence carries no wall-clock production time. The zero
	// time releases only for a format registered with the protocol binding,
	// whose binding covers the nonce; on the raw-key path it is refused as
	// stale. The age that decides is also measured from the bound nonce's
	// issue time.
	EvidenceTime() time.Time
	// BoundKey is the uncompressed SEC 1 P-256 public key the evidence
	// binds; a release is wrapped to it.
	BoundKey() []byte
	// KeyBinding is the value the evidence carries for BoundKey: its
	// SHA-512 digest, or, for a format registered with the protocol binding,
	// the BindingDigest of the protocol's report data, or, for one with a
	// bound vTPM (vtpmBound), the VTPMBindingDigest of the report data.
	KeyBinding() []byte
	// BindingParams are the algorithm parameters of the challenge the
	// evidence answers, as the appraisal found the evidence binds them: the
	// binding hash and the caller's ordered suite offer. A release is
	// wrapped with a suite of that offer on every binding path, or refused.
	BindingParams() Params
	// Nonce is the release nonce the appraisal found the evidence binds
	// (contract §3). A release is refused unless it is the nonce the
	// request presents, so the nonce's issue time is this evidence's.
	// An adapter must return only a nonce it verified inside the signed
	// evidence (the report data of confidential-VM evidence, the qualifying
	// data of a TPM quote), never one the caller supplied, and nil when the
	// evidence binds none. On the raw-key binding path the binding does not
	// cover the nonce, so this check and EvidenceTime prove freshness there.
	Nonce() []byte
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
}

// protocolBoundFormats are the confidential-VM evidence formats whose
// report data binds the recipient key by BindingDigest (contract §3). Their
// binding is never judged as the SHA-512 digest of the raw key, which would
// leave the nonce and the algorithm offer outside the binding.
var protocolBoundFormats = map[EvidenceFormat]bool{
	formatSEVSNPReport: true,
	formatTDXQuote:     true,
}

// The confidential-VM format names are the ones the confidential-VM attester
// returns, defined there once.
const (
	formatSEVSNPReport EvidenceFormat = confidentialvm.FormatSEVSNPReport
	formatTDXQuote     EvidenceFormat = confidentialvm.FormatTDXQuote
)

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

// AuditEvent records one release decision.
type AuditEvent struct {
	KeyID    string
	ResultID string
	Format   EvidenceFormat
	Released bool
	// Reason is empty on a release.
	Reason Reason
	At     time.Time
}

// AuditSink records release decisions.
type AuditSink interface {
	RecordRelease(ctx context.Context, ev AuditEvent) error
}

// Request asks for the key Record describes, whose Material is the key
// to release, against Appraisal.
type Request struct {
	Record    *keypolicy.Record
	Material  []byte
	Appraisal Appraisal
	// Nonce is the release nonce the caller presented, as
	// ChallengeStore.Consume took it (contract §6). The evidence must bind
	// it (Appraisal.Nonce): a request whose nonce is not the appraisal's
	// releases nothing, so NonceIssuedAt always times the appraised
	// evidence's own nonce.
	Nonce []byte
	// NonceIssuedAt is when Nonce was
	// issued: the server's timestamp ChallengeStore.Consume returns, never
	// a time the caller or the evidence reports. Evidence age is measured
	// from it (contract §3), so a release is refused once the nonce is older
	// than the maximum evidence age, however recent the evidence claims to
	// be. A zero time releases nothing.
	NonceIssuedAt time.Time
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

// Releaser decides releases.
type Releaser struct {
	registry *Registry
	audit    AuditSink
	now      func() time.Time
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

// NewReleaser returns a Releaser judging formats by registry and recording
// every decision to audit.
func NewReleaser(registry *Registry, audit AuditSink, opts ...Option) (*Releaser, error) {
	if registry == nil {
		return nil, ErrNilRegistry
	}
	if audit == nil {
		return nil, ErrNilAuditSink
	}
	r := &Releaser{registry: registry, audit: audit, now: time.Now}
	for _, opt := range opts {
		opt(r)
	}
	return r, nil
}

// Info returns the HPKE info a release of keyID is sealed with.
func Info(keyID string) []byte {
	info := make([]byte, 0, len(infoLabel)+1+len(keyID))
	info = append(info, infoLabel...)
	info = append(info, 0)
	return append(info, keyID...)
}

// ReleaseKey releases req.Material wrapped to the key req.Appraisal binds
// when the appraisal meets the release condition on req.Record's policy.
// An unmet condition returns a *RefusalError and no Release. Every decision
// is recorded to the audit sink first; a release the sink cannot record is
// withheld with an *AuditError.
func (r *Releaser) ReleaseKey(ctx context.Context, req Request) (*Release, error) {
	switch {
	case req.Record == nil:
		return nil, ErrNilRecord
	case req.Appraisal == nil:
		return nil, ErrNilAppraisal
	case len(req.Material) == 0:
		return nil, ErrNoMaterial
	}
	now := r.now()
	a := req.Appraisal
	ev := AuditEvent{KeyID: req.Record.KeyID, ResultID: a.ResultID(), Format: a.Format(), At: now}

	pub, suite, reason, detail := r.judge(req.Record, a, req.Nonce, req.NonceIssuedAt, now)
	if reason != "" {
		refusal := &RefusalError{KeyID: ev.KeyID, ResultID: ev.ResultID, Reason: reason, Detail: detail}
		ev.Reason = reason
		if err := r.audit.RecordRelease(ctx, ev); err != nil {
			return nil, errors.Join(refusal, &AuditError{Err: err})
		}
		return nil, refusal
	}

	rel, err := seal(pub, suite, req.Record.KeyID, ev.ResultID, req.Material)
	if err != nil {
		return nil, err
	}
	ev.Released = true
	if err := r.audit.RecordRelease(ctx, ev); err != nil {
		return nil, &AuditError{Err: err}
	}
	return rel, nil
}

// judge returns the bound public key and the suite the release is wrapped
// with when a meets rec's release condition at now, or the refusal reason
// and detail.
func (r *Releaser) judge(rec *keypolicy.Record, a Appraisal, nonce []byte, issued, now time.Time) (*ecdh.PublicKey, Suite, Reason, string) {
	if status := rec.EffectiveStatus(); status != keypolicy.StatusEnabled {
		return nil, "", ReasonKeyUnavailable, fmt.Sprintf("key status %s", status)
	}
	if rec.Policy == nil || rec.Policy.Release == nil {
		return nil, "", ReasonNoCondition, ""
	}
	cond := rec.Policy.Release
	if err := cond.Validate(); err != nil {
		return nil, "", ReasonInvalidCondition, err.Error()
	}
	if !a.Verified() {
		return nil, "", ReasonNotVerified, ""
	}
	class, ok := r.registry.Class(a.Format())
	if !ok {
		return nil, "", ReasonUnknownFormat, string(a.Format())
	}
	// The binding is step 6 of the decision and the class policy step 7:
	// a result that binds the wrong recipient key is refused as such, never
	// masked by a class refusal.
	bound := r.registry.protocolBound(a.Format())
	pub, suite, reason, detail := boundKey(a, bound)
	if reason != "" {
		return nil, "", reason, detail
	}
	// The issue time judged below is the presented nonce's, so it times
	// this evidence only when the evidence binds that same nonce.
	if len(nonce) != NonceSize || subtle.ConstantTimeCompare(a.Nonce(), nonce) != 1 {
		return nil, "", ReasonKeyBinding, "evidence does not bind the presented nonce"
	}
	if !slices.Contains(cond.PlatformClasses, class) {
		return nil, "", ReasonPlatformClass, class
	}
	if reason, detail := judgeRootClass(cond, a); reason != "" {
		return nil, "", reason, detail
	}
	if !slices.Contains(cond.ReferenceValues, a.ReferenceValues()) {
		return nil, "", ReasonReferenceValues, a.ReferenceValues()
	}
	measured := a.Measurements()
	for _, m := range cond.LaunchMeasurements {
		if got, ok := measured[m.Name]; !ok || !bytes.Equal(got, m.Digest) {
			return nil, "", ReasonMeasurement, m.Name
		}
	}
	if n := len(a.PolicyExceptions()); n > 0 {
		return nil, "", ReasonPolicyException, fmt.Sprintf("%d exception(s)", n)
	}
	// A production time is judged when the evidence carries one. Evidence
	// without one releases only when its binding is the protocol binding,
	// which the releaser computes over the nonce itself; on the raw-key path
	// the binding does not cover the nonce, so a missing time is refused.
	at := a.EvidenceTime()
	if at.IsZero() && !bound {
		return nil, "", ReasonEvidenceStale, "evidence time missing"
	}
	if at.After(now) {
		return nil, "", ReasonEvidenceFuture, ""
	}
	maxAge := cond.MaxEvidenceAge()
	if !at.IsZero() && now.Sub(at) > maxAge {
		return nil, "", ReasonEvidenceStale, ""
	}
	// The age that decides is the nonce's (contract §3): the server issued
	// it, so evidence that claims a recent production time is still stale
	// once its nonce is older than the maximum.
	if issued.IsZero() || issued.After(now) {
		return nil, "", ReasonEvidenceStale, "no server nonce issue time"
	}
	if age := now.Sub(issued); age > maxAge {
		return nil, "", ReasonEvidenceStale, fmt.Sprintf("nonce issued %s ago, maximum %s", age, maxAge)
	}
	return pub, suite, "", ""
}

// judgeRootClass checks the result's root class against the condition's
// minimum and, for a virtual TPM, its boundary against the accepted ones. A
// virtual TPM behind the hypervisor is only as good as its host, so it needs
// a host result.
func judgeRootClass(cond *keypolicy.ReleaseCondition, a Appraisal) (Reason, string) {
	root := claims.RootClass(a.RootClass())
	if root == "" {
		return ReasonRootClassMissing, ""
	}
	minimum := cond.EffectiveMinRootClass()
	if !root.AtLeast(minimum) {
		return ReasonRootClassBelowMinimum, fmt.Sprintf("%s below %s", root, minimum)
	}
	if root != claims.RootVirtual {
		return "", ""
	}
	boundary := a.VTPMBoundary()
	if !slices.Contains(cond.VTPMBoundaries, boundary) {
		return ReasonVTPMBoundary, boundary
	}
	if boundary == claims.BoundaryHypervisor {
		return judgeHost(minimum, a.HostResult())
	}
	return "", ""
}

// judgeHost judges the host result of a hypervisor vTPM, failing closed: the
// result must be present, verified and affirming, name an approved host
// class, and be
// rooted no lower than the condition's minimum, and never lower than
// platform-rooted, since a host is never virtual.
func judgeHost(minimum claims.RootClass, host *HostAppraisal) (Reason, string) {
	if host == nil || host.ResultID == "" {
		return ReasonNotVerified, "hypervisor vTPM without a host result"
	}
	if !host.Verified {
		return ReasonNotVerified, fmt.Sprintf("host result %s not verified", host.ResultID)
	}
	if !host.Affirming {
		return ReasonNotVerified, fmt.Sprintf("host result %s not affirming", host.ResultID)
	}
	if !claims.ValidHostClass(host.HostClass) {
		return ReasonNotVerified, fmt.Sprintf("host result %s: unknown host class %q", host.ResultID, host.HostClass)
	}
	if !minimum.AtLeast(claims.RootPlatformRooted) {
		minimum = claims.RootPlatformRooted
	}
	root := claims.RootClass(host.RootClass)
	if root == "" {
		return ReasonRootClassMissing, fmt.Sprintf("host result %s", host.ResultID)
	}
	if !root.AtLeast(minimum) {
		return ReasonRootClassBelowMinimum, fmt.Sprintf("host result %s: %s below %s", host.ResultID, root, minimum)
	}
	return "", ""
}

// boundKey parses the evidence's bound key as P-256 and checks that the
// evidence's binding is its digest: the protocol binding (protocolBinding)
// when the format is registered with it (protocolBound), otherwise the SHA-512 digest of the raw
// key, or the refusal reason and detail. On both paths it then returns the
// suite the release is wrapped with, one the bound offer names (selectSuite). On both
// paths a binding hash this build does not compute, or an offer with no suite this build
// seals with, is ReasonNoAllowedAlgorithm, not a mismatch.
func boundKey(a Appraisal, protocolBound bool) (*ecdh.PublicKey, Suite, Reason, string) {
	raw := a.BoundKey()
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, "", ReasonKeyBinding, "bound key is not a P-256 public key"
	}
	params := a.BindingParams()
	if _, ok := bindingHashes[params.BindingHash]; !ok {
		return nil, "", ReasonNoAllowedAlgorithm, fmt.Sprintf("%v: binding hash %q", ErrNoAllowedAlgorithm, params.BindingHash)
	}
	if protocolBound {
		want, err := protocolBinding(a, pub, params)
		if errors.Is(err, ErrNoAllowedAlgorithm) {
			return nil, "", ReasonNoAllowedAlgorithm, err.Error()
		}
		if err != nil {
			return nil, "", ReasonKeyBinding, fmt.Sprintf("binding digest: %v", err)
		}
		if subtle.ConstantTimeCompare(want, a.KeyBinding()) != 1 {
			return nil, "", ReasonKeyBinding, "binding is not the protocol binding digest of the bound key"
		}
	} else {
		sum := sha512.Sum512(raw)
		if subtle.ConstantTimeCompare(sum[:], a.KeyBinding()) != 1 {
			return nil, "", ReasonKeyBinding, "binding is not the SHA-512 digest of the bound key"
		}
	}
	suite, ok := selectSuite(params.Suites)
	if !ok {
		return nil, "", ReasonNoAllowedAlgorithm, fmt.Sprintf("%v: the bound offer names no suite this build seals with", ErrNoAllowedAlgorithm)
	}
	return pub, suite, "", ""
}

// vtpmBound is implemented by the appraisal of confidential-VM evidence in
// its bound-vTPM form (contract §3): the report data binds a vTPM
// attestation key, and that key certifies the recipient key as a TPM's
// attestation key does. VTPMAttestationKey returns the DER
// SubjectPublicKeyInfo of that attestation key, as the Verifier found the
// chain, or nil when the evidence carries no bound vTPM. VTPMKeyBinding
// returns the SHA-512 digest of the recipient key that attestation key
// certified, as the Verifier checked the certification, or nil when none
// was checked.
type vtpmBound interface {
	VTPMAttestationKey() []byte
	VTPMKeyBinding() []byte
}

// protocolBinding returns the report data protocol-bound evidence must
// carry: the VTPMBindingDigest of the vTPM attestation key when the
// appraisal established a bound vTPM, otherwise the BindingDigest of the
// recipient key. A bound vTPM releases only to the recipient key its
// attestation key certified: any other key, or no certification, is an error.
func protocolBinding(a Appraisal, pub *ecdh.PublicKey, params Params) ([]byte, error) {
	if v, ok := a.(vtpmBound); ok {
		if ak := v.VTPMAttestationKey(); len(ak) > 0 {
			sum := sha512.Sum512(a.BoundKey())
			if subtle.ConstantTimeCompare(sum[:], v.VTPMKeyBinding()) != 1 {
				return nil, errors.New("the vTPM attestation key did not certify the recipient key")
			}
			return VTPMBindingDigest(params, a.Nonce(), ak)
		}
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("bound key has no DER encoding: %w", err)
	}
	return BindingDigest(params, a.Nonce(), spki)
}

// sealSuites are the suites this build wraps a release with. On the
// raw-key path the suite offer is the adapter's report, which the binding
// does not authenticate; with one sealing suite no offer selects another.
// Before a second suite is added, negotiation must be limited to the
// protocol-bound paths, whose binding covers the offer.
var sealSuites = []Suite{SuiteDHKEMP256HKDFSHA256AES256GCM}

// selectSuite returns the suite a release is wrapped with, from the allowed
// set of the cryptographic agility contract (cryptoagility.Allowed over
// sealSuites): the first suite of offer in that set (contract §6), or, for an
// absent offer, the use's default when allowed and otherwise the strongest
// allowed suite (cryptoagility.Choose, agility contract §4).
func selectSuite(offer []Suite) (Suite, bool) {
	supported := make([]cryptoagility.Name, len(sealSuites))
	for i, s := range sealSuites {
		supported[i] = cryptoagility.Name(s)
	}
	allowed, err := cryptoagility.Allowed(cryptoagility.UseKeyReleaseWrap, cryptoagility.NewSet(supported...), nil, nil, nil)
	if err != nil {
		return "", false
	}
	var name cryptoagility.Name
	if len(offer) == 0 {
		name, err = cryptoagility.Choose(cryptoagility.UseKeyReleaseWrap, allowed)
	} else {
		names := make([]cryptoagility.Name, len(offer))
		for i, s := range offer {
			names[i] = cryptoagility.Name(s)
		}
		name, err = cryptoagility.Negotiate(names, allowed)
	}
	if err != nil {
		return "", false
	}
	return Suite(name), true
}

// seal wraps material to pub with suite, the suite selectSuite chose; a
// suite this build cannot seal with is an error, never another suite.
func seal(pub *ecdh.PublicKey, suite Suite, keyID, resultID string, material []byte) (*Release, error) {
	if suite != SuiteDHKEMP256HKDFSHA256AES256GCM {
		return nil, fmt.Errorf("keyrelease: cannot seal with suite %q", suite)
	}
	pk, err := hpke.NewDHKEMPublicKey(pub)
	if err != nil {
		return nil, fmt.Errorf("keyrelease: hpke public key: %w", err)
	}
	info := Info(keyID)
	ct, err := hpke.Seal(pk, hpke.HKDFSHA256(), hpke.AES256GCM(), info, material)
	if err != nil {
		return nil, fmt.Errorf("keyrelease: hpke seal: %w", err)
	}
	return &Release{
		KeyID:      keyID,
		ResultID:   resultID,
		Suite:      suite,
		Info:       info,
		Ciphertext: ct,
	}, nil
}
