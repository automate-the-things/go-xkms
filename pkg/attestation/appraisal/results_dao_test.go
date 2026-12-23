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
	"sync"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal"
	"github.com/jeremyhahn/go-xkms/pkg/attestation/appraisal/appraisaltest"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// daoResults returns results kept in a DAOResultStore over memory.
func daoResults(t *testing.T) (*appraisal.DAOResultStore, *appraisal.Results) {
	t.Helper()
	daos := testutil.NewMemoryDAOFactory()
	// NewStore ensures appraisal.DatabaseName on the factory.
	if _, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: daos}); err != nil {
		t.Fatal(err)
	}
	store, err := appraisal.NewDAOResultStore(daos)
	if err != nil {
		t.Fatal(err)
	}
	results, err := appraisal.NewResults(store)
	if err != nil {
		t.Fatal(err)
	}
	return store, results
}

func TestDAOResultStore_IsAtomic(t *testing.T) {
	store, _ := daoResults(t)
	var _ appraisal.AtomicResultStore = store
	ctx := context.Background()

	if stored, err := store.PutIfAbsent(ctx, "k", []byte("one")); err != nil || !stored {
		t.Fatalf("first PutIfAbsent = %v, %v", stored, err)
	}
	if stored, err := store.PutIfAbsent(ctx, "k", []byte("two")); err != nil || stored {
		t.Fatalf("second PutIfAbsent = %v, %v", stored, err)
	}
	if swapped, err := store.CompareAndSwap(ctx, "k", []byte("stale"), []byte("three")); err != nil || swapped {
		t.Fatalf("CompareAndSwap of a stale value = %v, %v", swapped, err)
	}
	if swapped, err := store.CompareAndSwap(ctx, "k", []byte("one"), []byte("three")); err != nil || !swapped {
		t.Fatalf("CompareAndSwap = %v, %v", swapped, err)
	}
	if swapped, err := store.CompareAndSwap(ctx, "absent", nil, []byte("x")); err != nil || swapped {
		t.Fatalf("CompareAndSwap of an absent key = %v, %v", swapped, err)
	}
	if got, found, err := store.Get(ctx, "k"); err != nil || !found || string(got) != "three" {
		t.Fatalf("Get = %q, %v, %v", got, found, err)
	}
}

// Concurrent Keeps of one identifier: exactly one keeps its result, every
// other is ErrResultExists, and the kept result is the winner's.
func TestDAOResultStore_KeepIsInsertOnly(t *testing.T) {
	_, results := daoResults(t)
	ctx := context.Background()
	const n = 16
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			errs[i] = results.Keep(ctx, "acme", &appraisal.AttestationResult{ID: "r1", ReferenceValues: string(rune('a' + i))})
		})
	}
	wg.Wait()
	winner := -1
	for i, err := range errs {
		switch {
		case err == nil:
			if winner >= 0 {
				t.Fatalf("Keeps %d and %d both kept identifier r1", winner, i)
			}
			winner = i
		case !errors.Is(err, appraisal.ErrResultExists):
			t.Fatalf("Keep %d = %v", i, err)
		}
	}
	if winner < 0 {
		t.Fatal("no Keep kept the result")
	}
	got, found, err := results.Get(ctx, "acme", "r1")
	if err != nil || !found || got.ReferenceValues != string(rune('a'+winner)) {
		t.Fatalf("kept result %+v, %v, %v; want the winner's", got, found, err)
	}
}

// Overlapping Records of one key: the newest quote's verdict stays Latest.
func TestDAOResultStore_RecordKeepsTheNewestVerdict(t *testing.T) {
	_, results := daoResults(t)
	ctx := context.Background()
	ak := []byte("attestation key certificate")
	const n = 16
	var wg sync.WaitGroup
	errs := make([]error, n)
	for i := range n {
		wg.Go(func() {
			errs[i] = results.Record(ctx, "acme", ak, &appraisal.AttestationResult{ID: string(rune('a' + i))},
				appraisal.QuoteClock{Clock: uint64(i + 1)})
		})
	}
	wg.Wait()
	for i, err := range errs {
		if err != nil && !errors.Is(err, appraisal.ErrResultContended) {
			t.Fatalf("Record %d = %v", i, err)
		}
	}
	got, found, err := results.Latest(ctx, "acme", ak)
	if err != nil || !found {
		t.Fatalf("Latest = %v, %v", found, err)
	}
	// A contended Record of the newest clock is an error, never a lost
	// update: the latest is the newest clock that was recorded.
	newest := uint64(0)
	for i, err := range errs {
		if err == nil && uint64(i+1) > newest {
			newest = uint64(i + 1)
		}
	}
	if got.QuoteClock.Clock != newest {
		t.Fatalf("latest clock %d, want the newest recorded %d", got.QuoteClock.Clock, newest)
	}
}

// A store without conditional writes cannot keep a result.
func TestResults_KeepRefusesANonAtomicStore(t *testing.T) {
	results, err := appraisal.NewResults(plainStore{appraisaltest.NewMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	err = results.Keep(context.Background(), "acme", &appraisal.AttestationResult{ID: "r1"})
	if !errors.Is(err, appraisal.ErrResultKeepNotAtomic) {
		t.Fatalf("Keep = %v, want ErrResultKeepNotAtomic", err)
	}
}

// An Appraiser keeps every result by identifier, so it refuses a results
// store without conditional writes when it is built, not after an appraisal.
func TestNewAppraiser_RefusesANonAtomicResultStore(t *testing.T) {
	store, err := appraisal.NewStore(appraisal.StoreConfig{DAOs: testutil.NewMemoryDAOFactory()})
	if err != nil {
		t.Fatal(err)
	}
	results, err := appraisal.NewResults(plainStore{appraisaltest.NewMemoryStore()})
	if err != nil {
		t.Fatal(err)
	}
	_, err = appraisal.NewAppraiser(store, appraisal.WithResults(results))
	if !errors.Is(err, appraisal.ErrResultKeepNotAtomic) || !errors.Is(err, appraisal.ErrInvalidConfig) {
		t.Fatalf("NewAppraiser = %v, want a configuration error for ErrResultKeepNotAtomic", err)
	}
	_, daoResults := daoResults(t)
	if _, err := appraisal.NewAppraiser(store, appraisal.WithResults(daoResults)); err != nil {
		t.Fatalf("NewAppraiser over an atomic store = %v", err)
	}
}
