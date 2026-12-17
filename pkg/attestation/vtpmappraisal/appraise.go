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
//     AK, quote and boot checks passed, affirming, not older than the
//     limit; the host EK certificate chains to the tenant's EK anchors, is
//     not a virtual TPM's, and is the host AK's;
//  2. the vTPM EK certificate: issued under the endorsement intermediate,
//     with the virtual TPM policy, its subject naming the host EK;
//  3. the vTPM AK certificate: chained to the tenant's AK anchors, with the
//     virtual TPM policy, the vTPM EK's;
//  4. the binding quote: signed by the host AK over the binding digest
//     H("xkms-vtpm-binding-v1" ‖ P ‖ nonce ‖ SPKI of the vTPM attestation
//     key), on the TPM boot and restart of the stored result and not before
//     it;
//  5. the VM quote, appraised against the VM's signed reference values, and
//     the vTPM state generation of the VM;
//  6. the result: root class virtual, boundary hypervisor, host class none.
//
// The first step that fails refuses the appraisal with its typed error.
package vtpmappraisal

import (
	"context"
	"crypto"
	"crypto/x509"
	"errors"
	"fmt"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/results"
)

// BindingDomain is the domain string of the vTPM binding digest.
const BindingDomain = "xkms-vtpm-binding-v1"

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

// GenerationSource returns the vTPM state generation the vTPM manager
// recorded for a VM at its last start; found is false when it has none.
type GenerationSource interface {
	Generation(ctx context.Context, vmID string) (generation uint64, found bool, err error)
}

// Evidence is what a vTPM appraisal judges: certificates and quotes only.
type Evidence struct {
	// Tenant is the caller's tenant: the host result is read from its
	// records and the VM quote appraised against its reference values.
	Tenant string
	// HostAKCertificate is the host's attestation key certificate; the
	// stored result of exactly this certificate is the host's.
	HostAKCertificate *x509.Certificate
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
	// Nonce is the verifier's fresh nonce; Params the canonical encoding
	// of the call's algorithm parameters (P); Hash the binding hash
	// (SHA-512 when zero).
	Nonce  []byte
	Params []byte
	Hash   crypto.Hash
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
	// Results are the stored attestation results the host result is read
	// from.
	Results *appraisal.Results
	// Quotes appraises the VM quote; the tenant's ek-root and ak-root
	// endorsements it keeps are the EK and AK anchors.
	Quotes *appraisal.Appraiser
	// EndorsementIntermediate is the only issuer of a vTPM EK certificate.
	EndorsementIntermediate *x509.Certificate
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
// the typed error of the first step that fails.
func (a *Appraiser) Appraise(ctx context.Context, ev *Evidence) (*Result, error) {
	return nil, errors.New("vtpm appraisal: not implemented")
}

// permanentIdentifier reads the permanent identifier an AK certificate
// carries in its subjectAltName.
func permanentIdentifier(cert *x509.Certificate) (string, error) {
	return "", errors.New("vtpm appraisal: not implemented")
}

// pemChain encodes leaf and then chain as PEM.
func pemChain(leaf *x509.Certificate, chain []*x509.Certificate) []byte {
	return nil
}
