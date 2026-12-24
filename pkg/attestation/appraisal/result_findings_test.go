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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/hex"
	"encoding/pem"
	"errors"
	"math/big"
	"strings"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/evidence"
	"github.com/jeremyhahn/go-xkms/pkg/scope"
)

// A result appraised for the empty tenant is read back with the empty
// tenant: retrieval normalizes the tenant as appraisal does.
func TestResults_EmptyTenantReadsBack(t *testing.T) {
	w, results, req := resultsWorld(t)
	result, err := w.app.AppraiseQuote(w.ctx, "", req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if _, found, err := results.Get(w.ctx, "", result.ID); err != nil || !found {
		t.Fatalf("Get(\"\", %s) = %v, %v; want the kept result", result.ID, found, err)
	}
	if _, found, err := results.Get(w.ctx, scope.SystemTenant, result.ID); err != nil || !found {
		t.Fatalf("Get(system, %s) = %v, %v; want the kept result", result.ID, found, err)
	}
	// The latest record reads back under either spelling too.
	if err := results.Record(w.ctx, "", req.AKCertificatePEM, result, QuoteClock{Clock: 1}); err != nil {
		t.Fatalf("Record(\"\"): %v", err)
	}
	for _, tenant := range []string{"", scope.SystemTenant} {
		if _, found, err := results.Latest(w.ctx, tenant, req.AKCertificatePEM); err != nil || !found {
			t.Fatalf("Latest(%q) = %v, %v; want the recorded result", tenant, found, err)
		}
		if list, err := results.List(w.ctx, tenant); err != nil || len(list) != 1 {
			t.Fatalf("List(%q) = %+v, %v; want one record", tenant, list, err)
		}
	}
}

// Host appraisal signs its result like AppraiseQuote: a failing issuer
// fails the appraisal and leaves both the kept results and the latest
// record untouched, and a working issuer's signature is what is stored.
func TestAppraiseHost_SignsBeforeItStores(t *testing.T) {
	t.Run("IssuerFails", func(t *testing.T) {
		w, results, req := resultsWorld(t)
		store := results.store
		ev := w.hostEvidence(t, req.PCRs, "launched")
		ev.LaunchPCRs = []uint32{16}
		ev = withLaunchLog(ev, req.LaunchLog)
		WithResultIssuer(&fakeResultIssuer{err: errors.New("no signing key")})(w.app)
		if _, err := w.app.AppraiseHost(w.ctx, w.tenant, ev); err == nil {
			t.Fatal("AppraiseHost succeeded without a signature")
		}
		stored, err := store.Scan(w.ctx, w.tenant)
		if err != nil {
			t.Fatal(err)
		}
		if len(stored) != 0 {
			t.Fatalf("a failed signature stored %d records", len(stored))
		}
	})
	t.Run("IssuerSigns", func(t *testing.T) {
		w, results, req := resultsWorld(t)
		WithResultIssuer(&fakeResultIssuer{})(w.app)
		ev := w.hostEvidence(t, req.PCRs, "launched")
		host, err := w.app.AppraiseHost(w.ctx, w.tenant, ev)
		if err != nil {
			t.Fatalf("AppraiseHost: %v", err)
		}
		kept, found, err := results.Get(w.ctx, w.tenant, host.ResultID)
		if err != nil || !found || len(kept.Results) != 2 {
			t.Fatalf("kept host result = %+v, %v, %v; want the signed result", kept, found, err)
		}
		latest, found, err := results.Latest(w.ctx, w.tenant, req.AKCertificatePEM)
		if err != nil || !found || len(latest.Result.Results) != 2 {
			t.Fatalf("latest host result = %+v, %v, %v; want the signed result", latest, found, err)
		}
	})
}

// An invalid reference-values name is refused before a result exists: no
// record is kept at request size, and the refusal quotes a bounded name.
func TestAppraise_RefusesAnInvalidReferenceValuesName(t *testing.T) {
	w, results, req := resultsWorld(t)
	store := results.store
	for name, rv := range map[string]string{
		"oversized": strings.Repeat("n", 1<<20),
		"slash":     "a/b",
	} {
		req.ReferenceValues = rv
		if _, err := w.app.AppraiseQuote(w.ctx, w.tenant, req); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("%s: AppraiseQuote = %v, want ErrInvalidName", name, err)
		} else if len(err.Error()) > 2*maxNameLen {
			t.Fatalf("%s: the refusal is %d bytes", name, len(err.Error()))
		}
		ev := w.hostEvidence(t, req.PCRs, rv)
		if _, err := w.app.AppraiseHost(w.ctx, w.tenant, ev); !errors.Is(err, ErrInvalidName) {
			t.Fatalf("%s: AppraiseHost = %v, want ErrInvalidName", name, err)
		}
	}
	stored, err := store.Scan(w.ctx, w.tenant)
	if err != nil {
		t.Fatal(err)
	}
	if len(stored) != 0 {
		t.Fatalf("refused appraisals stored %d records", len(stored))
	}
}

// pemExtensionAK issues an attestation key under ca whose certificate
// carries, in a private extension, the PEM of another certificate.
func pemExtensionAK(t *testing.T, ca *appraisaltest.Authority, embedded []byte) *appraisaltest.AttestationKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(time.Now().UnixNano()),
		Subject:      pkix.Name{CommonName: "attestation key with PEM text"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature,
		Policies:     []x509.OID{evidence.OIDTCGVerifiedTPMRestrictedPolicy},
		ExtraExtensions: []pkix.Extension{{
			Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
			Value: embedded,
		}},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Certificate, &key.PublicKey, ca.Key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return &appraisaltest.AttestationKey{Certificate: cert, Key: key}
}

// A verified leaf whose extension carries PEM text is recorded under its
// own DER, never under the certificate embedded in it: looking the result
// up by the leaf's PEM finds it, and by the embedded certificate does not.
func TestResults_LeafWithPEMTextRecordedUnderItsDER(t *testing.T) {
	w, results, _ := resultsWorld(t)
	embedded := w.akCA.CertificatePEM()
	w.ak = pemExtensionAK(t, w.akCA, embedded)
	log, quoted := launchedLog(t, workloadLaunch("01", "kept"))
	ev := w.hostEvidence(t, map[uint32][]byte{16: quoted}, "launched")
	req := launchQuoteRequest(ev, log)
	result, err := w.app.AppraiseQuote(w.ctx, w.tenant, req)
	if err != nil {
		t.Fatalf("AppraiseQuote: %v", err)
	}
	if !result.Verified {
		t.Fatalf("the leaf did not verify: %+v", result.Checks)
	}
	got, found, err := results.Latest(w.ctx, w.tenant, w.ak.CertificatePEM())
	if err != nil || !found || got.Result.ID != result.ID {
		t.Fatalf("Latest by the leaf = %+v, %v, %v; want result %s", got, found, err, result.ID)
	}
	sum := sha256.Sum256(w.ak.Certificate.Raw)
	if got.Subject != hex.EncodeToString(sum[:]) {
		t.Fatalf("subject = %s, want the leaf's DER hash", got.Subject)
	}
	if _, found, err := results.Latest(w.ctx, w.tenant, embedded); err != nil || found {
		t.Fatalf("the embedded certificate has a result: found=%v err=%v", found, err)
	}
	// The DER leaf names itself, not the PEM inside it.
	if AttestationSubject(w.ak.Certificate.Raw) != got.Subject {
		t.Fatal("AttestationSubject of the DER leaf is not its own hash")
	}
	if AttestationSubject(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: w.ak.Certificate.Raw})) != got.Subject {
		t.Fatal("AttestationSubject of the PEM leaf is not its DER hash")
	}
}
