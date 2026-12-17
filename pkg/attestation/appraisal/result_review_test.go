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
	"encoding/pem"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

// resultsWorld is a host world whose appraiser records into a memory
// results store, with a verified quote of one launch ready to appraise.
func resultsWorld(t *testing.T) (*verifierWorld, *Results, *AppraiseQuoteRequest) {
	t.Helper()
	w := newHostWorld(t)
	results, err := NewResults(appraisaltest.NewMemoryStore())
	if err != nil {
		t.Fatal(err)
	}
	WithResults(results)(w.app)
	log, quoted := launchedLog(t, workloadLaunch("01", "kept"))
	w.putReferenceValues(t, "launched", map[uint32][]byte{16: quoted})
	ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")
	return w, results, launchQuoteRequest(ev, log)
}

// A bundle whose first PEM block is not a certificate carries another
// device's certificate bytes in it: the appraisal verifies the first
// CERTIFICATE block, and the result is recorded under that leaf only.
func TestResults_RecordedUnderTheVerifiedLeaf(t *testing.T) {
	w, results, req := resultsWorld(t)
	leafPEM := req.AKCertificatePEM
	other := []byte("the certificate of another device")
	req.AKCertificatePEM = append(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: other}), leafPEM...)

	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if !result.Verified {
		t.Fatalf("the bundle did not verify: %+v", result.Checks)
	}
	otherPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: other})
	if _, found, err := results.Latest(w.ctx, w.tenant, otherPEM); err != nil || found {
		t.Fatalf("the quote changed another key's latest verdict: found=%v err=%v", found, err)
	}
	for name, lookup := range map[string][]byte{"leaf": leafPEM, "bundle": req.AKCertificatePEM} {
		got, found, err := results.Latest(w.ctx, w.tenant, lookup)
		if err != nil || !found || got.Result.ID != result.ID {
			t.Fatalf("Latest by %s = %+v, %v, %v; want result %s", name, got, found, err, result.ID)
		}
	}
}
