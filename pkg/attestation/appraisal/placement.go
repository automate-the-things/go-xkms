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

package appraisal

import (
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/google/go-tpm/tpm2"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/placement"
)

// maxPlacementDetail bounds Placement.Detail in bytes: a refusal can quote
// text of the request, and the result is stored.
const maxPlacementDetail = 256

// Placement is what a cloud provider's signed identity document says about
// where the appraised instance runs. The claims are the provider's word
// (class endorsed), not hardware evidence: neither they nor the outcome
// change the appraisal's verdict, its checks or its classes.
type Placement struct {
	// Outcome is pass when the document verified, forged when it was
	// refused, and absent when it could not be judged: no quote verified,
	// or the Appraiser has no current keys or no verifier for the provider.
	Outcome AppraisalOutcome `json:"outcome"`
	// Detail says why the outcome is not pass.
	Detail string `json:"detail,omitempty"`

	// The placement claims, set only when Outcome is pass. An empty one is
	// a claim the document does not state.
	InfrastructureProvider string `json:"infrastructure_provider,omitempty"`
	Region                 string `json:"region,omitempty"`
	Zone                   string `json:"zone,omitempty"`
	InstanceFamily         string `json:"instance_family,omitempty"`
}

// WithPlacementKeys sets the cached provider keys a request's
// ProviderDocument is verified with. The Appraiser only reads them; the host
// keeps them current. Without it every document is refused with
// placement.ErrKeysUnavailable in the result's Placement.
func WithPlacementKeys(keys *placement.Keys) Option {
	return func(a *Appraiser) {
		a.placementKeys = keys
	}
}

// placementBindingHashes names, for the register bank a quote selects, the
// hash of the binding the quote carries. Like the attested key release, the
// binding follows the bank, whose digest always fits a quote's qualifying
// data.
var placementBindingHashes = map[tpm2.TPMAlgID]string{
	tpm2.TPMAlgSHA256: "SHA-256",
	tpm2.TPMAlgSHA384: "SHA-384",
	tpm2.TPMAlgSHA512: "SHA-512",
}

// verifyQuote is evidence.VerifyQuote for a quote over in.QualifyingData, or
// with a provider document over the binding of in.QualifyingData and doc. The
// bank is read before the signature is checked, and the signature covers it.
// A document no binding can be computed for leaves a quote that passes every
// other check unproven; the quote is never checked against the plain nonce
// instead.
func verifyQuote(in evidence.QuoteInput, doc *placement.Document) (*evidence.Quote, error) {
	if doc == nil || len(in.Attest) == 0 || len(in.Signature) == 0 || in.Key == nil ||
		len(in.QualifyingData) == 0 || len(in.PCRs) == 0 {
		// With a document an input is missing, and VerifyQuote refuses that
		// before it compares anything.
		return evidence.VerifyQuote(in)
	}
	quote, err := evidence.ParseQuote(in.Attest)
	if err != nil {
		return nil, err
	}
	binding, err := placement.Binding(placementBindingHashes[quote.Bank], in.QualifyingData, doc.Document)
	if err != nil {
		return nil, verifyUnboundQuote(quote, in, err)
	}
	in.QualifyingData = binding
	return evidence.VerifyQuote(in)
}

// verifyUnboundQuote is the refusal of a quote whose qualifying data has no
// expected value, because of bindingErr. It is never nil. A signature or
// register values that do not verify keep their own refusal, so the document
// cannot hide them.
func verifyUnboundQuote(quote *evidence.Quote, in evidence.QuoteInput, bindingErr error) error {
	if err := quote.VerifySignature(in.Key, in.Signature); err != nil {
		return err
	}
	if err := quote.VerifyPCRValues(in.PCRs); err != nil {
		return err
	}
	return &evidence.Error{
		Class:  evidence.ClassAbsent,
		Check:  evidence.CheckQualifyingData,
		Reason: "the provider document has no binding to compare the quote against: " + bindingErr.Error(),
		Cause:  bindingErr,
	}
}

// appraisePlacement verifies the request's provider document at now and
// returns what it says; nil when the request carries none. quoteVerified is
// whether the quote check passed: with a document the quote then commits to it
// and to the nonce. That does not show that the document was issued to the
// machine whose TPM signed the quote.
func (a *Appraiser) appraisePlacement(req *AppraiseQuoteRequest, quoteVerified bool, now time.Time) *Placement {
	if req.ProviderDocument == nil {
		return nil
	}
	if a.placementKeys == nil {
		return refusedPlacement(placement.ErrKeysUnavailable)
	}
	if !quoteVerified {
		return &Placement{Outcome: AppraisalAbsent, Detail: "not evaluated: no verified quote"}
	}
	stated, err := placement.Verify(*req.ProviderDocument, req.Nonce, a.placementKeys, now)
	if err != nil {
		return refusedPlacement(err)
	}
	return endorsedPlacement(stated, claims.Check)
}

// refusedPlacement is the placement of a document refused with err: absent
// when the Appraiser lacks what it needs to judge the document, forged
// otherwise.
func refusedPlacement(err error) *Placement {
	outcome := AppraisalForged
	if errors.Is(err, placement.ErrKeysUnavailable) || errors.Is(err, placement.ErrUnknownProvider) {
		outcome = AppraisalAbsent
	}
	detail := err.Error()
	if len(detail) > maxPlacementDetail {
		detail = strings.ToValidUTF8(detail[:maxPlacementDetail], "") + "..."
	}
	return &Placement{Outcome: outcome, Detail: detail}
}

// endorsedPlacement is the placement of a verified document. Each claim it
// states passes check, the claim registry's, as endorsed; one that does not
// withholds them all.
func endorsedPlacement(stated placement.Claims, check func(name string, class claims.Class) error) *Placement {
	p := &Placement{
		Outcome:                AppraisalPass,
		InfrastructureProvider: string(stated.InfrastructureProvider),
		Region:                 stated.Region,
		Zone:                   stated.Zone,
		InstanceFamily:         stated.InstanceFamily,
	}
	for _, claim := range []struct{ name, value string }{
		{"infrastructure_provider", p.InfrastructureProvider},
		{"region", p.Region},
		{"zone", p.Zone},
		{"instance_family", p.InstanceFamily},
	} {
		if claim.value == "" {
			continue
		}
		if err := check(claim.name, claims.ClassEndorsed); err != nil {
			return &Placement{Outcome: AppraisalAbsent, Detail: fmt.Sprintf("claim %s: %v", claim.name, err)}
		}
	}
	return p
}
