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
	"errors"
	"testing"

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
