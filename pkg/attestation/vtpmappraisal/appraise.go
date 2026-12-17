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
// machine (SPEC row virtual-tpm-appraisal): a VM quote by a vTPM counts
// only when the host's hardware TPM quotes the vTPM's attestation key in
// a binding quote, and the result is never above the host's.
//
// The appraisal order:
//
//  1. the host's attestation results: present, for the caller's tenant,
//     unexpired, of a known class, affirming or warning;
//  2. the binding quote: signed by the host attestation key the host
//     result appraised, its qualifying data the binding digest
//     H("xkms-vtpm-binding-v1" ‖ P ‖ nonce ‖ SPKI of the vTPM attestation
//     key) (attested-key-release engineering §3);
//  3. the VM quote: signed by the bound vTPM attestation key over the
//     nonce, its PCR values matching its digest;
//  4. the vTPM boundary and its state generation.
//
// The first step that fails refuses the appraisal with its typed error.
package vtpmappraisal

import (
	"crypto"
	"crypto/x509"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
)

// BindingDomain is the domain string of the vTPM binding digest.
const BindingDomain = "xkms-vtpm-binding-v1"

// Class is the trust class of a root of trust or of a result, ordered
// from the weakest: a virtual root is below a hardware root.
type Class string

// The classes.
const (
	ClassVirtual  Class = "virtual"
	ClassHardware Class = "hardware"
)

func classRank(c Class) int {
	switch c {
	case ClassVirtual:
		return 1
	case ClassHardware:
		return 2
	default:
		return 0
	}
}

// Boundary is where a vTPM's state and execution live.
type Boundary string

// The vTPM boundaries.
const (
	// BoundaryHostProcess is a vTPM run by the host as its own process
	// (the vTPM Manager's swtpm instances): the host can read its state.
	BoundaryHostProcess Boundary = "host-process"
	// BoundaryConfidentialVM is a vTPM inside the guest's confidential
	// boundary (an SVSM service or a TD partition).
	BoundaryConfidentialVM Boundary = "confidential-vm"
)

func knownBoundary(b Boundary) bool {
	return b == BoundaryHostProcess || b == BoundaryConfidentialVM
}

// Quote is a TPM2_Quote: the TPMS_ATTEST, the signature over it and the
// values of the quoted registers.
type Quote struct {
	Attest    []byte         `json:"attest"`
	Signature []byte         `json:"signature"`
	PCRs      map[int][]byte `json:"pcrs"`
}

// Evidence is what a vTPM appraisal judges.
type Evidence struct {
	// Tenant is the caller's tenant; the host results must be its own.
	Tenant string
	// Host are the host's attestation results (every layer), already
	// verified by the caller, and HostAK the attestation key that host
	// appraisal verified: both come from the same host appraisal.
	Host   []results.Result
	HostAK crypto.PublicKey
	// Binding is the host's quote binding the vTPM attestation key.
	Binding *Quote
	// VTPMAK is the vTPM's attestation key and Quote its quote of the VM.
	VTPMAK crypto.PublicKey
	Quote  *Quote
	// Nonce is the verifier's fresh nonce; Params the canonical encoding
	// of the call's algorithm parameters (P); Hash the binding hash
	// (SHA-512 when zero).
	Nonce  []byte
	Params []byte
	Hash   crypto.Hash
	// Boundary and Generation are the vTPM's boundary and the state
	// generation its manager recorded at the last start.
	Boundary   Boundary
	Generation uint64
}

// Result is the vTPM layer's attestation result.
type Result struct {
	Tenant      string              `json:"tenant"`
	AppraisedAt time.Time           `json:"appraised-at"`
	Class       Class               `json:"class"`
	Status      results.Tier        `json:"status"`
	TrustVector results.TrustVector `json:"trust-vector"`
	RootClass   Class               `json:"root.class"`
	Boundary    Boundary            `json:"vtpm.boundary"`
	HostClass   Class               `json:"host.class"`
	HostResult  results.Tier        `json:"host.result"`
	Generation  uint64              `json:"vtpm.generation"`
}

// BindingDigest is H(BindingDomain ‖ params ‖ nonce ‖ SPKI of ak), the
// qualifying data of the host's binding quote.
func BindingDigest(hash crypto.Hash, params, nonce []byte, ak crypto.PublicKey) ([]byte, error) {
	if hash == 0 {
		hash = crypto.SHA512
	}
	if !hash.Available() {
		return nil, fmt.Errorf("vtpm binding digest: hash %v is not available", hash)
	}
	spki, err := x509.MarshalPKIXPublicKey(ak)
	if err != nil {
		return nil, fmt.Errorf("vtpm binding digest: encode the vTPM attestation key: %w", err)
	}
	h := hash.New()
	h.Write([]byte(BindingDomain))
	h.Write(params)
	h.Write(nonce)
	h.Write(spki)
	return h.Sum(nil), nil
}

// Appraiser appraises vTPM evidence.
type Appraiser struct {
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
// the typed error of the first step that fails.
func (a *Appraiser) Appraise(ev *Evidence) (*Result, error) {
	if ev == nil {
		return nil, fmt.Errorf("%w: no evidence", ErrHostResultMissing)
	}
	now := a.now()
	hostClass, hostTier, err := appraiseHost(ev, now)
	if err != nil {
		return nil, err
	}
	if ev.Binding == nil {
		return nil, ErrBindingQuoteMissing
	}
	digest, err := BindingDigest(ev.Hash, ev.Params, ev.Nonce, ev.VTPMAK)
	if err != nil {
		return nil, fmt.Errorf("%w: %w", ErrBindingQuoteRefused, err)
	}
	if _, err := evidence.VerifyQuote(evidence.QuoteInput{
		Attest: ev.Binding.Attest, Signature: ev.Binding.Signature, Key: ev.HostAK,
		QualifyingData: digest, PCRs: ev.Binding.PCRs,
	}); err != nil {
		return nil, fmt.Errorf("%w: under the host attestation key: %w", ErrBindingQuoteRefused, err)
	}
	if ev.Quote == nil {
		return nil, fmt.Errorf("%w: no VM quote", ErrVMQuoteRefused)
	}
	if _, err := evidence.VerifyQuote(evidence.QuoteInput{
		Attest: ev.Quote.Attest, Signature: ev.Quote.Signature, Key: ev.VTPMAK,
		QualifyingData: ev.Nonce, PCRs: ev.Quote.PCRs,
	}); err != nil {
		return nil, fmt.Errorf("%w: under the vTPM attestation key: %w", ErrVMQuoteRefused, err)
	}
	if !knownBoundary(ev.Boundary) {
		return nil, fmt.Errorf("%w: %q", ErrBoundaryUnknown, ev.Boundary)
	}
	if ev.Generation == 0 {
		return nil, ErrGenerationMissing
	}

	vector := results.TrustVector{InstanceIdentity: results.ValueAffirming}
	status := vector.Status()
	if worse(hostTier, status) {
		status = hostTier
	}
	class := ClassVirtual
	if classRank(hostClass) < classRank(class) {
		class = hostClass
	}
	return &Result{
		Tenant: ev.Tenant, AppraisedAt: now, Class: class, Status: status,
		TrustVector: vector, RootClass: hostClass, Boundary: ev.Boundary,
		HostClass: hostClass, HostResult: hostTier, Generation: ev.Generation,
	}, nil
}

// appraiseHost is step 1: it returns the host's class and its worst tier.
func appraiseHost(ev *Evidence, now time.Time) (Class, results.Tier, error) {
	if len(ev.Host) == 0 {
		return "", "", ErrHostResultMissing
	}
	if ev.Tenant == "" {
		return "", "", fmt.Errorf("%w: no tenant", ErrHostResultRefused)
	}
	tier := results.TierNone
	var class Class
	for i, r := range ev.Host {
		if r.Tenant != ev.Tenant {
			return "", "", fmt.Errorf("%w: result %d is for tenant %q, not %q", ErrHostResultRefused, i, r.Tenant, ev.Tenant)
		}
		if r.ExpiresAt == 0 || now.Unix() >= r.ExpiresAt {
			return "", "", fmt.Errorf("%w: result %d (%s layer) has expired", ErrHostResultRefused, i, r.Layer)
		}
		c := hostClassOf(r.Class)
		if c == "" {
			return "", "", fmt.Errorf("%w: result %d has unknown class %q", ErrHostResultRefused, i, r.Class)
		}
		if class != "" && c != class {
			return "", "", fmt.Errorf("%w: results disagree on the host class", ErrHostResultRefused)
		}
		class = c
		if r.Status != r.TrustVector.Status() {
			return "", "", fmt.Errorf("%w: result %d status %q is not its trust vector's", ErrHostResultRefused, i, r.Status)
		}
		if worse(r.Status, tier) {
			tier = r.Status
		}
	}
	if tier != results.TierAffirming && tier != results.TierWarning {
		return "", "", fmt.Errorf("%w: host result is %q", ErrHostResultRefused, tier)
	}
	return class, tier, nil
}

// hostClassOf maps a host result's attester class to its root class; a
// class it does not know maps to "".
func hostClassOf(attester string) Class {
	if attester == results.ClassTPM2 {
		return ClassHardware
	}
	return ""
}

func tierRank(t results.Tier) int {
	switch t {
	case results.TierAffirming:
		return 1
	case results.TierWarning:
		return 2
	case results.TierContraindicated:
		return 3
	default:
		return 0
	}
}

// worse reports whether a is a worse tier than b.
func worse(a, b results.Tier) bool { return tierRank(a) > tierRank(b) }

// RequireClass is the key-release gate: it refuses a result that is not
// affirming or warning, or whose class is below min. An unknown class, of
// the result or of the policy, is refused.
func RequireClass(r *Result, min Class) error {
	if r == nil {
		return fmt.Errorf("%w: no result", ErrClassBelowPolicy)
	}
	if classRank(min) == 0 {
		return fmt.Errorf("%w: unknown policy class %q", ErrClassBelowPolicy, min)
	}
	if r.Status != results.TierAffirming && r.Status != results.TierWarning {
		return fmt.Errorf("%w: result is %q", ErrClassBelowPolicy, r.Status)
	}
	if classRank(r.Class) < classRank(min) {
		return fmt.Errorf("%w: result class %q, policy class %q", ErrClassBelowPolicy, r.Class, min)
	}
	return nil
}
