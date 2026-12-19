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
	"errors"
	"fmt"
	"slices"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// EvidenceFormat names an evidence format the Verifier appraises, for
// example a TPM quote or a confidential VM attestation report. It is a name
// in the shared attestation format registry.
type EvidenceFormat = format.Name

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
	// EvidenceTime is when the evidence was produced.
	EvidenceTime() time.Time
	// BoundKey is the uncompressed SEC 1 P-256 public key the evidence
	// binds; a release is wrapped to it.
	BoundKey() []byte
	// KeyBinding is the value the evidence carries for BoundKey: its
	// SHA-512 digest.
	KeyBinding() []byte
	// RootClass is the root class the appraisal established for the
	// attesting TPM (a claims.RootClass name), or "" when it cannot tell;
	// a result without a root class releases nothing.
	RootClass() string
	// VTPMBoundary is the boundary of a virtual TPM (a claims boundary
	// name), or "" for a TPM that is not virtual.
	VTPMBoundary() string
	// HostResult names the signed host appraisal a virtual TPM runs on
	// (the vm layer's host.result claim) by its identifier, "" when there
	// is none, and reports whether that result is affirming. A hypervisor
	// vTPM releases only on an identified, affirming host result.
	HostResult() (id string, affirming bool)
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
	registry *format.Registry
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

// NewReleaser returns a Releaser judging formats by the platform class their
// entry in registry, the shared attestation format registry, names, and
// recording every decision to audit.
func NewReleaser(registry *format.Registry, audit AuditSink, opts ...Option) (*Releaser, error) {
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

	pub, reason, detail := r.judge(req.Record, a, now)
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

// notReleaseTargets are the hardware classes whose evidence never releases a
// key, whatever a release condition lists (docs/attested-key-release/
// engineering.md §2): trustzone evidence -- dice, Android key attestation --
// attests a device key, not a workload a key could be released to.
var notReleaseTargets = map[string]bool{"trustzone": true}

// judge returns the bound public key when a meets rec's release
// condition at now, or the refusal reason and detail.
func (r *Releaser) judge(rec *keypolicy.Record, a Appraisal, now time.Time) (*ecdh.PublicKey, Reason, string) {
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
	if notReleaseTargets[class] {
		return nil, ReasonClassUnsupported, class + " is not a release target"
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
	at := a.EvidenceTime()
	if at.After(now) {
		return nil, ReasonEvidenceFuture, ""
	}
	if at.IsZero() || now.Sub(at) > cond.MaxEvidenceAge() {
		return nil, ReasonEvidenceStale, ""
	}
	pub, err := boundKey(a)
	if err != nil {
		return nil, ReasonKeyBinding, err.Error()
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
	// An empty minimum is platform-rooted, never virtual.
	minimum := cond.MinRootClass
	if minimum == "" {
		minimum = claims.RootPlatformRooted
	}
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
		if id, affirming := a.HostResult(); id == "" || !affirming {
			return ReasonNotVerified, "hypervisor vTPM without an identified, affirming host result"
		}
	}
	return "", ""
}

// boundKey checks that the evidence's binding is the SHA-512 digest of
// its bound key and parses that key as P-256.
func boundKey(a Appraisal) (*ecdh.PublicKey, error) {
	raw := a.BoundKey()
	sum := sha512.Sum512(raw)
	if subtle.ConstantTimeCompare(sum[:], a.KeyBinding()) != 1 {
		return nil, errors.New("binding is not the SHA-512 digest of the bound key")
	}
	pub, err := ecdh.P256().NewPublicKey(raw)
	if err != nil {
		return nil, errors.New("bound key is not a P-256 public key")
	}
	return pub, nil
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
