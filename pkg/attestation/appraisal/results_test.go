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

package appraisal_test

import (
	"context"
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
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
)

var akPEM = []byte("-----BEGIN CERTIFICATE-----\nAQID\n-----END CERTIFICATE-----\n")

func newResults(t *testing.T, store appraisal.ResultStore) *appraisal.Results {
	t.Helper()
	results, err := appraisal.NewResults(store)
	if err != nil {
		t.Fatal(err)
	}
	return results
}

// TestResults_RecordsLatestPerKeyAndTenant proves the store keeps the latest
// appraisal per attestation key and per tenant.
func TestResults_RecordsLatestPerKeyAndTenant(t *testing.T) {
	ctx := context.Background()
	results := newResults(t, appraisaltest.NewMemoryStore())
	if _, found, err := results.Latest(ctx, "acme", akPEM); err != nil || found {
		t.Fatalf("before any appraisal: found=%v err=%v", found, err)
	}
	if err := results.Record(ctx, "acme", akPEM, &appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, Verified: true}, appraisal.QuoteClock{Clock: 1}); err != nil {
		t.Fatal(err)
	}
	rec, found, err := results.Latest(ctx, "acme", akPEM)
	if err != nil || !found || !rec.Result.Verified || rec.Subject != appraisal.AttestationSubject(akPEM) {
		t.Fatalf("Latest = %+v, %v, %v", rec, found, err)
	}
	list, err := results.List(ctx, "acme")
	if err != nil || len(list) != 1 {
		t.Fatalf("List = %+v, %v", list, err)
	}
	if list, err := results.List(ctx, "globex"); err != nil || len(list) != 0 {
		t.Fatalf("another tenant sees the results: %+v, %v", list, err)
	}
}

// TestResults_ReplayedOlderQuoteDoesNotReplaceLatest: the TPM clock only
// moves forward, so a result of an older quote recorded after a newer one
// leaves the newer verdict as the latest; a newer quote still replaces it.
func TestResults_ReplayedOlderQuoteDoesNotReplaceLatest(t *testing.T) {
	for name, store := range map[string]appraisal.ResultStore{
		"atomic": appraisaltest.NewMemoryStore(),
		"plain":  plainStore{appraisaltest.NewMemoryStore()},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			results := newResults(t, store)
			record := func(r appraisal.AttestationResult, clock uint64) {
				t.Helper()
				if err := results.Record(ctx, "acme", akPEM, &r, appraisal.QuoteClock{Clock: clock}); err != nil {
					t.Fatal(err)
				}
			}
			record(appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, CryptographicFailure: true}, 200)
			record(appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, Verified: true}, 100)
			rec, found, err := results.Latest(ctx, "acme", akPEM)
			if err != nil || !found {
				t.Fatalf("Latest: found=%v err=%v", found, err)
			}
			if rec.Result.Verified || !rec.Result.CryptographicFailure || rec.QuoteClock.Clock != 200 {
				t.Fatalf("an older quote replaced the latest verdict: clock=%+v %+v", rec.QuoteClock, rec.Result)
			}
			record(appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, Verified: true}, 300)
			if rec, _, _ = results.Latest(ctx, "acme", akPEM); !rec.Result.Verified || rec.QuoteClock.Clock != 300 {
				t.Fatalf("a newer quote did not replace the latest verdict: clock=%+v %+v", rec.QuoteClock, rec.Result)
			}
		})
	}
}

// TestResults_OrdersByResetAndRestartBeforeClock proves a quote taken after
// a TPM reset or restart is newer than one taken before it, even when a
// non-orderly shutdown wound the TPM clock back: the verdict of the later
// boot replaces the earlier one, and a quote from the earlier boot never
// replaces it.
func TestResults_OrdersByResetAndRestartBeforeClock(t *testing.T) {
	for name, store := range map[string]appraisal.ResultStore{
		"atomic": appraisaltest.NewMemoryStore(),
		"plain":  plainStore{appraisaltest.NewMemoryStore()},
	} {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			results := newResults(t, store)
			record := func(r appraisal.AttestationResult, clock appraisal.QuoteClock) {
				t.Helper()
				if err := results.Record(ctx, "acme", akPEM, &r, clock); err != nil {
					t.Fatal(err)
				}
			}
			latest := func() *appraisal.ResultRecord {
				t.Helper()
				rec, found, err := results.Latest(ctx, "acme", akPEM)
				if err != nil || !found {
					t.Fatalf("Latest: found=%v err=%v", found, err)
				}
				return rec
			}
			record(appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, Verified: true}, appraisal.QuoteClock{ResetCount: 1, Clock: 5000})
			// Power cut: the TPM resets and its clock restarts lower.
			record(appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, CryptographicFailure: true}, appraisal.QuoteClock{ResetCount: 2, Clock: 10})
			if rec := latest(); rec.Result.Verified {
				t.Fatalf("a quote after a TPM reset did not replace the verdict: %+v", rec)
			}
			// A quote from before the reset, however high its clock, is older.
			record(appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, Verified: true}, appraisal.QuoteClock{ResetCount: 1, Clock: 9000})
			if rec := latest(); rec.Result.Verified {
				t.Fatalf("a quote from before the TPM reset replaced the verdict: %+v", rec)
			}
			// A restart within the same reset is newer than the clock alone says.
			record(appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, Verified: true}, appraisal.QuoteClock{ResetCount: 2, RestartCount: 1, Clock: 1})
			if rec := latest(); !rec.Result.Verified || rec.QuoteClock.RestartCount != 1 {
				t.Fatalf("a quote after a TPM restart did not replace the verdict: %+v", rec)
			}
			record(appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, CryptographicFailure: true}, appraisal.QuoteClock{ResetCount: 2, Clock: 999})
			if rec := latest(); !rec.Result.Verified {
				t.Fatalf("a quote from before the TPM restart replaced the verdict: %+v", rec)
			}
		})
	}
}

// plainStore hides the conditional writes of the store it wraps.
type plainStore struct{ s *appraisaltest.MemoryStore }

func (p plainStore) Get(ctx context.Context, key string) ([]byte, bool, error) {
	return p.s.Get(ctx, key)
}
func (p plainStore) Put(ctx context.Context, key string, value []byte) error {
	return p.s.Put(ctx, key, value)
}
func (p plainStore) Scan(ctx context.Context, prefix string) (map[string][]byte, error) {
	return p.s.Scan(ctx, prefix)
}

// contendedStore loses every conditional write.
type contendedStore struct{ *appraisaltest.MemoryStore }

func (contendedStore) PutIfAbsent(context.Context, string, []byte) (bool, error) { return false, nil }

func TestResults_Errors(t *testing.T) {
	ctx := context.Background()
	if _, err := appraisal.NewResults(nil); !errors.Is(err, appraisal.ErrResultsConfig) {
		t.Fatalf("nil store: %v", err)
	}
	failing := appraisaltest.NewMemoryStore()
	failing.Fail = context.DeadlineExceeded
	if err := newResults(t, failing).Record(ctx, "acme", akPEM, &appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion}, appraisal.QuoteClock{Clock: 1}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("an unrecorded result must be an error: %v", err)
	}
	err := newResults(t, contendedStore{appraisaltest.NewMemoryStore()}).Record(ctx, "acme", akPEM, &appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion}, appraisal.QuoteClock{Clock: 1})
	if !errors.Is(err, appraisal.ErrResultContended) {
		t.Fatalf("contended write: %v", err)
	}
	results := newResults(t, appraisaltest.NewMemoryStore())
	if err := results.Record(ctx, "a/b", akPEM, &appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion}, appraisal.QuoteClock{Clock: 1}); err == nil {
		t.Fatal("a tenant holding '/' must be refused")
	}
	// The empty tenant is the system tenant, as at appraisal: it lists the
	// system tenant's results, not an error.
	if list, err := results.List(ctx, ""); err != nil || len(list) != 0 {
		t.Fatalf("List(\"\") = %+v, %v; want the system tenant's (empty) list", list, err)
	}
	if _, err := results.List(ctx, "a/b"); err == nil {
		t.Fatal("a tenant holding '/' must be refused on List")
	}
	if err := results.Record(ctx, "acme", akPEM, nil, appraisal.QuoteClock{Clock: 1}); !errors.Is(err, appraisal.ErrNilRequest) {
		t.Fatalf("nil result: %v", err)
	}
}

// TestAttestationSubject: the subject is the hex SHA-256 of the leaf DER,
// the same for PEM and DER input.
func TestAttestationSubject(t *testing.T) {
	der := []byte{1, 2, 3}
	if appraisal.AttestationSubject(akPEM) != appraisal.AttestationSubject(der) {
		t.Fatal("PEM and DER of one certificate name different subjects")
	}
	if got := appraisal.AttestationSubject(der); got != "039058c6f2c0cb492c533b0a4d14ef77cc0f78abccced5287d84a1a2011cfb81" {
		t.Fatalf("subject = %s", got)
	}
}

// overtakenStore runs overtake once, between Record's read of the latest
// result and its swap: another appraisal stores its result there first.
type overtakenStore struct {
	*appraisaltest.MemoryStore
	overtake func()
	swaps    int
}

func (s *overtakenStore) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	s.swaps++
	if s.swaps == 1 {
		s.overtake()
	}
	return s.MemoryStore.CompareAndSwap(ctx, key, expected, next)
}

// TestResults_LostSwapKeepsNewer: after a swap lost to another writer the
// result of the newer quote is the latest, whichever of the two it is: an
// older one is not tried again over a newer one, and a newer one is tried
// again over an older one.
func TestResults_LostSwapKeepsNewer(t *testing.T) {
	ctx := context.Background()
	success := appraisal.AttestationResult{Verified: true}
	failure := appraisal.AttestationResult{CryptographicFailure: true}
	for _, tc := range []struct {
		name         string
		between      appraisal.AttestationResult
		betweenClock uint64
		caller       appraisal.AttestationResult
		callerClock  uint64
		swaps        int
	}{
		{"newer failure stored between", failure, 300, success, 200, 1},
		{"older success stored between", success, 200, failure, 300, 2},
	} {
		t.Run(tc.name, func(t *testing.T) {
			memory := appraisaltest.NewMemoryStore()
			record := func(store appraisal.ResultStore, r appraisal.AttestationResult, clock uint64) {
				t.Helper()
				r.FormatVersion = appraisal.ResultFormatVersion
				if err := newResults(t, store).Record(ctx, "acme", akPEM, &r, appraisal.QuoteClock{Clock: clock}); err != nil {
					t.Fatalf("Record at clock %d: %v", clock, err)
				}
			}
			record(memory, success, 100)
			store := &overtakenStore{MemoryStore: memory, overtake: func() {
				record(memory, tc.between, tc.betweenClock)
			}}
			record(store, tc.caller, tc.callerClock)

			if store.swaps != tc.swaps {
				t.Errorf("%d swaps, want %d", store.swaps, tc.swaps)
			}
			rec, found, err := newResults(t, memory).Latest(ctx, "acme", akPEM)
			if err != nil || !found {
				t.Fatalf("Latest: found=%v err=%v", found, err)
			}
			if rec.Result.Verified || !rec.Result.CryptographicFailure || rec.QuoteClock.Clock != 300 {
				t.Errorf("latest is not the newer failure: clock=%+v %+v", rec.QuoteClock, rec.Result)
			}
		})
	}
}

// subjectLeaf returns a self-signed certificate holding extensions.
func subjectLeaf(t *testing.T, extensions ...pkix.Extension) *x509.Certificate {
	t.Helper()
	// local-keygen-ok: stands in for a TPM-resident attestation key, made per test.
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:    big.NewInt(1),
		Subject:         pkix.Name{CommonName: "attestation key"},
		NotBefore:       time.Now().Add(-time.Hour),
		NotAfter:        time.Now().Add(time.Hour),
		ExtraExtensions: extensions,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

// TestAttestationSubject_DERFirst: PEM text inside a DER certificate does not
// name the subject, and in a PEM file the leaf does, not the block before it.
func TestAttestationSubject_DERFirst(t *testing.T) {
	subjectOf := func(cert *x509.Certificate) string {
		sum := sha256.Sum256(cert.Raw)
		return hex.EncodeToString(sum[:])
	}
	inner := subjectLeaf(t)
	innerPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: inner.Raw})

	outer := subjectLeaf(t, pkix.Extension{
		Id:    asn1.ObjectIdentifier{1, 3, 6, 1, 4, 1, 99999, 1},
		Value: append([]byte("\n"), innerPEM...),
	})
	if block, _ := pem.Decode(outer.Raw); block == nil || block.Type != "CERTIFICATE" {
		t.Fatal("the DER certificate holds no PEM certificate a decoder finds: the case proves nothing")
	}
	if got := appraisal.AttestationSubject(outer.Raw); got != subjectOf(outer) {
		t.Errorf("DER holding PEM text: subject = %s, want the DER certificate's %s", got, subjectOf(outer))
	}

	publicKey := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: inner.RawSubjectPublicKeyInfo})
	if got := appraisal.AttestationSubject(append(publicKey, innerPEM...)); got != subjectOf(inner) {
		t.Errorf("PEM with a public key first: subject = %s, want the leaf's %s", got, subjectOf(inner))
	}
}

// TestResults_GetLayerRefusesAmbiguous: a kept token answers for a layer
// only when its ID names the record it is kept in, and it answers alone.
func TestResults_GetLayerRefusesAmbiguous(t *testing.T) {
	ctx := context.Background()
	const id = "0102030405060708090a0b0c0d0e0f10"
	own := signedLayerToken(appraisal.LayerResultID(id, "boot"), "boot")
	foreign := signedLayerToken(appraisal.LayerResultID("b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2b2", "boot"), "boot")
	otherForeign := signedLayerToken(appraisal.LayerResultID("c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3c3", "boot"), "boot")
	for _, tc := range []struct {
		name   string
		tokens []string
		found  bool
	}{
		{"token of this record", []string{own}, true},
		{"token of another record", []string{foreign}, false},
		{"two tokens of other records", []string{foreign, otherForeign}, false},
		{"token of this record after a foreign one", []string{foreign, own}, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			results := newResults(t, appraisaltest.NewMemoryStore())
			kept := currentResult(id)
			kept.Results = tc.tokens
			if err := results.Keep(ctx, formatTenant, kept); err != nil {
				t.Fatalf("Keep: %v", err)
			}
			got, found, err := results.GetLayer(ctx, formatTenant, id, "boot")
			if err != nil || found != tc.found || (got != nil) != tc.found {
				t.Fatalf("GetLayer = %+v, %v, %v; want found=%v", got, found, err, tc.found)
			}
			if tc.found && (len(got.Results) != 1 || got.Results[0] != own) {
				t.Fatalf("GetLayer results = %q, want only the requested token %q", got.Results, own)
			}
		})
	}
}

// TestResults_UndecodableRecord: a stored record that does not decode is an
// error to Latest, is left out by List and is replaced by Record.
func TestResults_UndecodableRecord(t *testing.T) {
	ctx := context.Background()
	for name, stored := range map[string]string{
		"not JSON":            "not a record",
		"result of no object": `{"subject":"ab","result":"verified"}`,
	} {
		t.Run(name, func(t *testing.T) {
			store := appraisaltest.NewMemoryStore()
			results := newResults(t, store)
			other := []byte("another attestation key")
			record := func(ak []byte) {
				t.Helper()
				if err := results.Record(ctx, "acme", ak, &appraisal.AttestationResult{FormatVersion: appraisal.ResultFormatVersion, Verified: true}, appraisal.QuoteClock{Clock: 1}); err != nil {
					t.Fatalf("Record: %v", err)
				}
			}
			record(other)
			if err := store.Put(ctx, "acme/result/"+appraisal.AttestationSubject(akPEM), []byte(stored)); err != nil {
				t.Fatal(err)
			}

			if rec, found, err := results.Latest(ctx, "acme", akPEM); err == nil || found || rec != nil {
				t.Fatalf("Latest = %+v, %v, %v; want an error and no record", rec, found, err)
			}
			list, err := results.List(ctx, "acme")
			if err != nil || len(list) != 1 || list[0].Subject != appraisal.AttestationSubject(other) {
				t.Fatalf("List = %+v, %v; want the other key's record alone", list, err)
			}

			record(akPEM)
			rec, found, err := results.Latest(ctx, "acme", akPEM)
			if err != nil || !found || !rec.Result.Verified || rec.Subject != appraisal.AttestationSubject(akPEM) {
				t.Fatalf("Latest after Record = %+v, %v, %v; want the new result", rec, found, err)
			}
			if list, err := results.List(ctx, "acme"); err != nil || len(list) != 2 {
				t.Fatalf("List after Record = %+v, %v; want both records", list, err)
			}
		})
	}
}
