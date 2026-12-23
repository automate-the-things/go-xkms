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
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

type fakeResultIssuer struct {
	tenant string
	seen   *AttestationResult
	err    error
}

func (f *fakeResultIssuer) IssueResults(tenant string, result *AttestationResult) ([]string, error) {
	f.tenant, f.seen = tenant, result
	if f.err != nil {
		return nil, f.err
	}
	return []string{"hardware.jws", "boot.jws"}, nil
}

func TestAppraiser_IssuesResultsAfterAppraisal(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	issuer := &fakeResultIssuer{}
	WithResultIssuer(issuer)(w.app)
	nonce := []byte("verifier-nonce-r")
	result := w.appraise(t, w.pcrs, nonce, nonce)

	if issuer.seen == nil || issuer.tenant != w.tenant {
		t.Fatalf("issuer called with tenant %q result %v, want the appraisal of %q", issuer.tenant, issuer.seen, w.tenant)
	}
	if !issuer.seen.Verified || len(issuer.seen.Checks) == 0 {
		t.Fatalf("issuer saw %+v, want the finished verdict", issuer.seen)
	}
	if len(result.Results) != 2 || result.Results[0] != "hardware.jws" || result.Results[1] != "boot.jws" {
		t.Fatalf("Results = %v, want the issued per-layer results", result.Results)
	}
}

func TestAppraiser_WithoutIssuerIssuesNoResults(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	nonce := []byte("verifier-nonce-n")
	if result := w.appraise(t, w.pcrs, nonce, nonce); result.Results != nil {
		t.Fatalf("Results = %v, want none without an issuer", result.Results)
	}
}

func TestAppraiser_UnsignableResultIsAnError(t *testing.T) {
	w := newVerifierWorld(t)
	w.endorse(t)
	sentinel := errors.New("signer offline")
	WithResultIssuer(&fakeResultIssuer{err: sentinel})(w.app)
	nonce := []byte("verifier-nonce-e")
	quote, err := appraisaltest.SignQuote(w.ak, w.pcrs, nonce)
	if err != nil {
		t.Fatal(err)
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(),
		Quote:            quote.Attest,
		Signature:        quote.Signature,
		Nonce:            nonce,
		PCRs:             w.pcrs,
		ReferenceValues:  "golden",
	})
	if !errors.Is(err, sentinel) || result != nil {
		t.Fatalf("AppraiseQuote = %v, %v; want no result and the signing error", result, err)
	}
}
