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
	"encoding/json"
	"errors"
	"slices"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/claims"
)

// refusedAsVirtual checks that result refuses the attestation key as a virtual
// TPM's and keeps the root class.
func refusedAsVirtual(t *testing.T, result *AttestationResult) {
	t.Helper()
	if result.Verified {
		t.Errorf("the quote of a virtual TPM alone verified: %+v", result.Checks)
	}
	if result.RootClass != claims.RootVirtual {
		t.Errorf("root class = %q, want %q", result.RootClass, claims.RootVirtual)
	}
	if !slices.Contains(result.Checks, virtualAKCheck()) {
		t.Errorf("checks = %+v, want %+v among them", result.Checks, virtualAKCheck())
	}
}

// A quote signed with the key of a virtual TPM says nothing about the host the
// TPM is on, so AppraiseQuote does not verify it: the returned and the kept
// result name the virtual root class and are not verified. A caller that has checked the binding to the host gets the quote appraised.
func TestAppraiseQuote_VirtualTPMAloneNotVerified(t *testing.T) {
	for name, tc := range map[string]struct {
		ek        func(t *testing.T, w *rootClassWorld) *x509.Certificate
		virtualAK bool
		virtual   bool
	}{
		"virtual AK": {
			ek:        func(*testing.T, *rootClassWorld) *x509.Certificate { return nil },
			virtualAK: true, virtual: true,
		},
		"virtual EK": {
			ek:      func(t *testing.T, w *rootClassWorld) *x509.Certificate { return issueEK(t, w.intermediate, true) },
			virtual: true,
		},
		"platform EK": {
			ek: func(t *testing.T, w *rootClassWorld) *x509.Certificate { return issueEK(t, w.intermediate, false) },
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newRootClassWorld(t)
			kept, err := NewResults(appraisaltest.NewMemoryStore())
			if err != nil {
				t.Fatal(err)
			}
			WithResults(kept)(w.app)

			ek := tc.ek(t, w)
			w.akNamingEK(t, ek, tc.virtualAK)
			var ekPEM []byte
			if ek != nil {
				ekPEM = pemOf(ek)
			}
			req := w.quoteRequest(t, ekPEM)
			result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
			if err != nil {
				t.Fatalf("AppraiseQuote: %v", err)
			}
			record, found, err := kept.Get(w.ctx, w.tenant, result.ID)
			if err != nil || !found {
				t.Fatalf("kept result: found %v, %v", found, err)
			}
			if tc.virtual {
				refusedAsVirtual(t, result)
				refusedAsVirtual(t, record)
			} else if !result.Verified {
				t.Errorf("the quote of a platform TPM did not verify: %+v", result.Checks)
			}

			bound, err := w.app.AppraiseBoundVirtualQuote(w.ctx, w.tenant, req)
			if err != nil {
				t.Fatalf("AppraiseBoundVirtualQuote: %v", err)
			}
			if !bound.Verified || bound.RootClass != result.RootClass {
				t.Errorf("bound quote: verified %v, root class %q, want true and %q: %+v", bound.Verified, bound.RootClass, result.RootClass, bound.Checks)
			}

			// The exception is for that one call: the request does not keep it.
			again, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
			if err != nil {
				t.Fatalf("AppraiseQuote again: %v", err)
			}
			if again.Verified == tc.virtual {
				t.Errorf("AppraiseQuote after the bound call: verified = %v", again.Verified)
			}
		})
	}
}

// No field of a request's JSON asks for the exception, and a request with the
// exception does not write it out.
func TestAppraiseQuote_JSONCannotAcceptAVirtualTPM(t *testing.T) {
	w := newRootClassWorld(t)
	w.akNamingEK(t, nil, true)
	req := w.quoteRequest(t, nil)
	raw, err := json.Marshal(req)
	if err != nil {
		t.Fatal(err)
	}
	accepting := *req
	accepting.boundVirtualTPM = true
	if got, err := json.Marshal(accepting); err != nil || string(got) != string(raw) {
		t.Errorf("a request with the exception encodes as %s, %v; want %s", got, err, raw)
	}

	var fields map[string]any
	if err := json.Unmarshal(raw, &fields); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"boundVirtualTPM", "BoundVirtualTPM", "bound_virtual_tpm", "bound-virtual-tpm", "boundvirtualtpm"} {
		fields[name] = true
	}
	if raw, err = json.Marshal(fields); err != nil {
		t.Fatal(err)
	}
	var asked AppraiseQuoteRequest
	if err := json.Unmarshal(raw, &asked); err != nil {
		t.Fatal(err)
	}
	if asked.boundVirtualTPM {
		t.Error("the JSON of a request set the exception")
	}
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &asked)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	refusedAsVirtual(t, result)
}

func TestAppraiseBoundVirtualQuote_NilRequest(t *testing.T) {
	w := newVerifierWorld(t)
	if result, err := w.app.AppraiseBoundVirtualQuote(w.ctx, w.tenant, nil); !errors.Is(err, ErrNilRequest) || result != nil {
		t.Errorf("result %+v, err %v, want none and %v", result, err, ErrNilRequest)
	}
}
