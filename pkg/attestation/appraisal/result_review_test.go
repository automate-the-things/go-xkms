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
	"encoding/pem"
	"errors"
	"strings"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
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

// failingKeepStore fails every insert of a result kept by identifier.
type failingKeepStore struct {
	*appraisaltest.MemoryStore
}

var errKeepFailed = errors.New("keep failed")

func (s failingKeepStore) PutIfAbsent(ctx context.Context, key string, value []byte) (bool, error) {
	if strings.Contains(key, resultIDSegment) {
		return false, errKeepFailed
	}
	return s.MemoryStore.PutIfAbsent(ctx, key, value)
}

// The latest result is recorded only after the result is signed and kept
// by its identifier: a signing or a keep failure leaves Latest as it was.
func TestResults_LatestOnlyAfterSignAndKeep(t *testing.T) {
	t.Run("SigningFails", func(t *testing.T) {
		w, results, req := resultsWorld(t)
		WithResultIssuer(&fakeResultIssuer{err: errors.New("no signing key")})(w.app)
		if _, err := w.app.AppraiseQuote(w.ctx, w.tenant, req); err == nil {
			t.Fatal("AppraiseQuote succeeded without a signature")
		}
		if got, found, err := results.Latest(w.ctx, w.tenant, req.AKCertificatePEM); err != nil || found {
			t.Fatalf("an unsigned result became the latest: %+v, %v", got, err)
		}
	})
	t.Run("KeepFails", func(t *testing.T) {
		w := newHostWorld(t)
		results, err := NewResults(failingKeepStore{appraisaltest.NewMemoryStore()})
		if err != nil {
			t.Fatal(err)
		}
		WithResults(results)(w.app)
		log, quoted := launchedLog(t, workloadLaunch("01", "kept"))
		w.putReferenceValues(t, "launched", map[uint32][]byte{16: quoted})
		ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")
		req := launchQuoteRequest(ev, log)
		if _, err := w.app.AppraiseQuote(w.ctx, w.tenant, req); !errors.Is(err, errKeepFailed) {
			t.Fatalf("AppraiseQuote = %v, want the keep failure", err)
		}
		if got, found, err := results.Latest(w.ctx, w.tenant, req.AKCertificatePEM); err != nil || found {
			t.Fatalf("a result not kept became the latest: %+v, %v", got, err)
		}
		ev.LaunchPCRs = []uint32{16}
		if _, err := w.app.AppraiseHost(w.ctx, w.tenant, withLaunchLog(ev, log)); !errors.Is(err, errKeepFailed) {
			t.Fatalf("AppraiseHost = %v, want the keep failure", err)
		}
		if got, found, err := results.Latest(w.ctx, w.tenant, req.AKCertificatePEM); err != nil || found {
			t.Fatalf("a host result not kept became the latest: %+v, %v", got, err)
		}
	})
	t.Run("LatestCarriesTheSignedResult", func(t *testing.T) {
		w, results, req := resultsWorld(t)
		WithResultIssuer(&fakeResultIssuer{})(w.app)
		result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
		if err != nil {
			t.Fatal(err)
		}
		got, found, err := results.Latest(w.ctx, w.tenant, req.AKCertificatePEM)
		if err != nil || !found || len(got.Result.Results) == 0 || got.Result.Results[0] != result.Results[0] {
			t.Fatalf("Latest = %+v, %v, %v; want the signed result", got, found, err)
		}
	})
}

// The appraiser takes the empty tenant as the system tenant: what it
// appraises for "" is kept where the system tenant reads it.
func TestResults_SystemTenantSpelling(t *testing.T) {
	w, results, req := resultsWorld(t)
	result, err := w.app.AppraiseQuote(w.ctx, "", req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	ev := w.hostEvidence(t, req.PCRs, "launched")
	host, err := w.app.AppraiseHost(w.ctx, "", ev)
	if err != nil {
		t.Fatalf("AppraiseHost: %v", err)
	}
	for _, id := range []string{result.ID, host.ResultID} {
		if _, found, err := results.Get(w.ctx, scope.SystemTenant, id); err != nil || !found {
			t.Fatalf("Get(system, %s) = %v, %v", id, found, err)
		}
	}
}
