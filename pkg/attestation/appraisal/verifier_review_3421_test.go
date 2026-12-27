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
	"crypto/x509"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
)

// A withdrawn AK intermediate supplied in the AK chain does not carry the
// attestation key to the still-endorsed ak-root above it: the quote does
// not verify and establishes no root class (SPEC trust-roots).
func TestVerifier_WithdrawnAKIntermediateUnderEndorsedRootRefused(t *testing.T) {
	for name, roots := range map[string]func(intermediate *x509.Certificate) *platformRoots{
		"quarantined": func(intermediate *x509.Certificate) *platformRoots {
			return &platformRoots{byPurpose: map[truststore.CertPurpose][]*x509.Certificate{
				truststore.PurposeSynced: {intermediate},
			}}
		},
		"removed": func(intermediate *x509.Certificate) *platformRoots {
			return &platformRoots{removed: []string{truststore.Fingerprint(intermediate)}}
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newVerifierWorld(t)
			w.endorse(t)
			intermediate := w.issueAKUnderIntermediate(t)
			request := func() *AppraiseQuoteRequest {
				nonce := []byte("withdrawn-ak-intermediate")
				quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, nonce)
				if err != nil {
					t.Fatal(err)
				}
				return &AppraiseQuoteRequest{
					AKCertificatePEM: append(w.ak.CertificatePEM(), pemOf(intermediate)...),
					Quote:            quote.Attest,
					Signature:        quote.Signature,
					Nonce:            nonce,
					PCRs:             w.pcrs,
					ReferenceValues:  "golden",
				}
			}
			w.withPlatformRoots(t, &platformRoots{})
			before, err := w.app.AppraiseQuote(w.ctx, w.tenant, request())
			if err != nil {
				t.Fatalf("AppraiseQuote: %v", err)
			}
			if !before.Verified {
				t.Fatalf("before the withdrawal the quote did not verify: %+v", before.Checks)
			}
			w.withPlatformRoots(t, roots(intermediate))
			after, err := w.app.AppraiseQuote(w.ctx, w.tenant, request())
			if err != nil {
				t.Fatalf("AppraiseQuote: %v", err)
			}
			if after.Verified || outcomeOf(after, AppraisalCheckAKCertificate) == AppraisalPass || after.RootClass != "" {
				t.Fatalf("a withdrawn AK intermediate still chained the attestation key: verified=%v root class=%q checks=%+v", after.Verified, after.RootClass, after.Checks)
			}
		})
	}
}
