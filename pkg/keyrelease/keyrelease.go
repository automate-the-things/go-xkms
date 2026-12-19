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
	// when the evidence carries no wall-clock production time (a TPM quote
	// carries only TPM uptime). The release judges a given time; the age
	// that decides is always measured from the bound nonce's issue time.
	EvidenceTime() time.Time
	// BoundKey is the uncompressed SEC 1 P-256 public key the evidence
	// binds; a release is wrapped to it.
	BoundKey() []byte
	// KeyBinding is the value the evidence carries for BoundKey: its
	// SHA-512 digest, or, when the appraisal is a ProtocolBinding, the
	// BindingDigest of the protocol's report data.
	KeyBinding() []byte
	// Nonce is the release nonce the appraisal found the evidence binds
	// (contract §3). A release is refused unless it is the nonce the
	// request presents, so the nonce's issue time is this evidence's.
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

// ProtocolBinding is implemented by an appraisal whose evidence binds the
// recipient key as the protocol's report data does (contract §3): a
// confidential VM's report data is BindingDigest over the challenge's
// algorithm parameters, the nonce the evidence binds and the recipient key
// as DER SubjectPublicKeyInfo. KeyBinding is then judged against that
// digest, not against the SHA-512 digest of the raw key. An appraisal of a
// confidential-VM evidence format (protocolBoundFormats, or a format
// registered under the same class as one) must implement it:
// one that does not releases nothing. The release is wrapped with a suite
// the bound offer names, or refused.
type ProtocolBinding interface {
	// BindingParams are the algorithm parameters of the challenge the
	// evidence answers.
	BindingParams() Params
}

// protocolBoundFormats are the confidential-VM evidence formats whose
// report data binds the recipient key by BindingDigest (contract §3). Their
// binding is never judged as the SHA-512 digest of the raw key, which would
// leave the nonce and the algorithm offer outside the binding.
var protocolBoundFormats = map[EvidenceFormat]bool{
	"sev-snp-report": true,
	"tdx-quote":      true,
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

	pub, reason, detail := r.judge(req.Record, a, req.Nonce, req.NonceIssuedAt, now)
	if reason != "" {
		refusal := &RefusalError{KeyID: ev.KeyID, ResultID: ev.ResultID, Reason: reason, Detail: detail}
		ev.Reason = reason
		if err := r.audit.RecordRelease(ctx, ev); err != nil {
			return nil, errors.Join(refusal, &AuditError{Err: err})
		}
		return nil, refusal
	}

	rel, err := seal(pub, req.Record.KeyID, ev.ResultID, req.Material)
	if err != nil {
		return nil, err
	}
	ev.Released = true
	if err := r.audit.RecordRelease(ctx, ev); err != nil {
		return nil, &AuditError{Err: err}
	}
	return rel, nil
}

// judge returns the bound public key when a meets rec's release
// condition at now, or the refusal reason and detail.
func (r *Releaser) judge(rec *keypolicy.Record, a Appraisal, nonce []byte, issued, now time.Time) (*ecdh.PublicKey, Reason, string) {
	if status := rec.EffectiveStatus(); status != keypolicy.StatusEnabled {
		return nil, ReasonKeyUnavailable, fmt.Sprintf("key status %s", status)
	}
	if rec.Policy == nil || rec.Policy.Release == nil {
		return nil, ReasonNoCondition, ""
	}
	cond := rec.Policy.Release
	if err := cond.Validate(); err != nil {
		return nil, ReasonInvalidCondition, err.Error()
	}
	if !a.Verified() {
		return nil, ReasonNotVerified, ""
	}
	class, ok := r.registry.Class(a.Format())
	if !ok {
		return nil, ReasonUnknownFormat, string(a.Format())
	}
	// The binding is step 6 of the decision and the class policy step 7:
	// a result that binds the wrong recipient key is refused as such, never
	// masked by a class refusal.
	pub, reason, detail := boundKey(a, r.registry.protocolBound(a.Format()))
	if reason != "" {
		return nil, reason, detail
	}
	// The issue time judged below is the presented nonce's, so it times
	// this evidence only when the evidence binds that same nonce.
	if len(nonce) != NonceSize || subtle.ConstantTimeCompare(a.Nonce(), nonce) != 1 {
		return nil, ReasonKeyBinding, "evidence does not bind the presented nonce"
	}
	if !slices.Contains(cond.PlatformClasses, class) {
		return nil, ReasonPlatformClass, class
	}
	if reason, detail := judgeRootClass(cond, a); reason != "" {
		return nil, reason, detail
	}
	if !slices.Contains(cond.ReferenceValues, a.ReferenceValues()) {
		return nil, ReasonReferenceValues, a.ReferenceValues()
	}
	measured := a.Measurements()
	for _, m := range cond.LaunchMeasurements {
		if got, ok := measured[m.Name]; !ok || !bytes.Equal(got, m.Digest) {
			return nil, ReasonMeasurement, m.Name
		}
	}
	if n := len(a.PolicyExceptions()); n > 0 {
		return nil, ReasonPolicyException, fmt.Sprintf("%d exception(s)", n)
	}
	// A production time is judged when the evidence carries one. A TPM
	// quote carries only TPM uptime, so its adapter leaves the time unset:
	// the nonce's issue time below then decides alone, as the contract (§3)
	// defines the age.
	at := a.EvidenceTime()
	if at.After(now) {
		return nil, ReasonEvidenceFuture, ""
	}
	maxAge := cond.MaxEvidenceAge()
	if !at.IsZero() && now.Sub(at) > maxAge {
		return nil, ReasonEvidenceStale, ""
	}
	// The age that decides is the nonce's (contract §3): the server issued
	// it, so evidence that claims a recent production time is still stale
	// once its nonce is older than the maximum.
	if issued.IsZero() || issued.After(now) {
		return nil, ReasonEvidenceStale, "no server nonce issue time"
	}
	if age := now.Sub(issued); age > maxAge {
		return nil, ReasonEvidenceStale, fmt.Sprintf("nonce issued %s ago, maximum %s", age, maxAge)
	}
	return pub, "", ""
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
// evidence's binding is its digest: BindingDigest over the parameters, the
// bound nonce and the DER key for a ProtocolBinding, otherwise the SHA-512
// digest of the raw key, or the refusal reason and detail. A binding hash
// this build does not compute, or a bound offer without the suite the
// release is wrapped with, is ReasonNoAllowedAlgorithm, not a mismatch; a
// confidential-VM format whose appraisal is not a ProtocolBinding is
// ReasonKeyBinding, whatever vTPM boundary it names. An absent suite offer
// is the default suite (contract §6).
func boundKey(a Appraisal, protocolBound bool) (*ecdh.PublicKey, Reason, string) {
	raw := a.BoundKey()
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, ReasonKeyBinding, "bound key is not a P-256 public key"
	}
	pb, ok := a.(ProtocolBinding)
	if !ok {
		// A confidential VM's report data binds the nonce, the offer and a
		// key by a binding digest (contract §3), whatever vTPM boundary the
		// appraisal names: the SHA-512 digest of the raw key leaves the
		// nonce and the offer outside the binding, so it never judges one.
		if protocolBound {
			return nil, ReasonKeyBinding, fmt.Sprintf("%s evidence is not judged by the protocol binding digest", a.Format())
		}
		sum := sha512.Sum512(raw)
		if subtle.ConstantTimeCompare(sum[:], a.KeyBinding()) != 1 {
			return nil, ReasonKeyBinding, "binding is not the SHA-512 digest of the bound key"
		}
		return pub, "", ""
	}
	spki, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return nil, ReasonKeyBinding, fmt.Sprintf("bound key has no DER encoding: %v", err)
	}
	params := pb.BindingParams()
	want, err := BindingDigest(params, a.Nonce(), spki)
	if errors.Is(err, ErrNoAllowedAlgorithm) {
		return nil, ReasonNoAllowedAlgorithm, err.Error()
	}
	if err != nil {
		return nil, ReasonKeyBinding, fmt.Sprintf("binding digest: %v", err)
	}
	if subtle.ConstantTimeCompare(want, a.KeyBinding()) != 1 {
		return nil, ReasonKeyBinding, "binding is not the protocol binding digest of the bound key"
	}
	// The release is wrapped with the one suite this build seals with, the
	// default, so the offer the evidence binds must name it, or be absent:
	// an absent offer means the default (contract §6).
	if len(params.Suites) > 0 && !slices.Contains(params.Suites, SuiteDHKEMP256HKDFSHA256AES256GCM) {
		return nil, ReasonNoAllowedAlgorithm, fmt.Sprintf("the bound offer does not name %s", SuiteDHKEMP256HKDFSHA256AES256GCM)
	}
	return pub, "", ""
}

func seal(pub *ecdh.PublicKey, keyID, resultID string, material []byte) (*Release, error) {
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
		Suite:      SuiteDHKEMP256HKDFSHA256AES256GCM,
		Info:       info,
		Ciphertext: ct,
	}, nil
}
