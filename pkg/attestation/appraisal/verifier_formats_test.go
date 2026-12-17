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
	"context"
	"errors"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/format"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
)

// withFormats replaces the world's Appraiser with one built on the same
// store and the given format registry.
func (w *verifierWorld) withFormats(t *testing.T, formats *format.Registry) {
	t.Helper()
	store, err := NewStore(StoreConfig{DAOs: dao.NewStoreFactory(w.kv)})
	if err != nil {
		t.Fatal(err)
	}
	if w.app, err = NewAppraiser(store, WithFormats(formats)); err != nil {
		t.Fatal(err)
	}
}

func quoteFormatEntry() format.Entry {
	return format.Entry{
		Name:         QuoteFormat,
		Class:        "tpm",
		RootPurposes: []string{string(EndorsementAKRoot)},
		Verifier: format.VerifierFunc(func(context.Context, format.Evidence) (*format.Result, error) {
			return &format.Result{}, nil
		}),
	}
}

// The registry, not the stored endorsements, decides whether a build
// appraises TPM quotes: a store populated while tpm was registered no longer
// verifies a quote once it is removed, and the refusal names the format
// (#3265).
func TestVerifier_RemovedFormatRefusesQuotesAgainstStoredRoots(t *testing.T) {
	w := newVerifierWorld(t)
	withTPM, err := format.NewRegistry(quoteFormatEntry())
	if err != nil {
		t.Fatal(err)
	}
	w.withFormats(t, withTPM)
	w.endorse(t)
	if result := w.appraise(t, w.pcrs, []byte("n"), []byte("n")); !result.Verified {
		t.Fatalf("a registered tpm format did not appraise the quote: %+v", result)
	}

	withoutTPM, err := format.NewRegistry()
	if err != nil {
		t.Fatal(err)
	}
	w.withFormats(t, withoutTPM)
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, &AppraiseQuoteRequest{
		AKCertificatePEM: w.ak.CertificatePEM(), Nonce: []byte("n"), PCRs: w.pcrs, ReferenceValues: "golden",
	})
	if !errors.Is(err, format.ErrUnknownFormat) {
		t.Fatalf("a quote was appraised with tpm removed from the registry: result %+v, err %v", result, err)
	}
	var named *format.UnknownFormatError
	if !errors.As(err, &named) || named.Name != QuoteFormat {
		t.Fatalf("the refusal does not name the tpm format: %v", err)
	}
}
