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

package software

import (
	"context"
	"crypto"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"flag"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/file"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// The service resolves a key named by a caller through ListKeys, so the
// benchmarks here measure a named-key operation as that listing, the choice
// of the named key from it, and the operation itself. Run them with
//
//	go test -run '^$' -bench NamedKey ./pkg/backend/software
//
// The store is a file store in the benchmark's temporary directory; set
// TMPDIR to measure another file system.

// namedKeyCallers is the number of callers of the concurrent cases.
const namedKeyCallers = 8

// namedKeyTarget is the common name of the key the benchmarks address.
const namedKeyTarget = "bench-target"

// namedKeyWriter is the common name of the key writeKeysMeanwhile writes.
const namedKeyWriter = "bench-writer"

// namedKeyAttrs returns the attributes of key i of a store of mixed types:
// ECDSA, Ed25519, AES and ML-DSA in turn.
func namedKeyAttrs(cn string, i int) *types.KeyAttributes {
	attrs := &types.KeyAttributes{CN: cn, KeyType: backend.KEY_TYPE_SIGNING, StoreType: backend.STORE_SW}
	switch i % 4 {
	case 0:
		attrs.KeyAlgorithm = x509.ECDSA
		attrs.ECCAttributes = &types.ECCAttributes{Curve: elliptic.P256()}
	case 1:
		attrs.KeyAlgorithm = x509.Ed25519
	case 2:
		attrs.KeyType = backend.KEY_TYPE_SECRET
		attrs.SymmetricAlgorithm = types.SymmetricAES256GCM
	default:
		attrs.QuantumAttributes = &types.QuantumAttributes{Algorithm: types.QuantumAlgorithmMLDSA44}
	}
	return attrs
}

// storedNamedKeyAttrs returns the attributes of key i of the store
// newNamedKeyStore fills; key 0 is the target.
func storedNamedKeyAttrs(i int) *types.KeyAttributes {
	if i == 0 {
		return namedKeyAttrs(namedKeyTarget, 0)
	}
	return namedKeyAttrs(fmt.Sprintf("bench-%d", i), i)
}

// createStoredNamedKeys creates the first n keys of the store.
func createStoredNamedKeys(ctx context.Context, be *SoftwareBackend, n int) error {
	for i := range n {
		if err := createNamedKey(ctx, be, storedNamedKeyAttrs(i)); err != nil {
			return fmt.Errorf("create key %d: %w", i, err)
		}
	}
	return nil
}

// createNamedKey creates the key attrs describe.
func createNamedKey(ctx context.Context, be *SoftwareBackend, attrs *types.KeyAttributes) error {
	if attrs.IsSymmetric() {
		_, err := be.GenerateSymmetricKey(ctx, attrs)
		return err
	}
	_, err := be.GenerateKey(ctx, attrs)
	return err
}

// newNamedKeyStore returns a software backend over a file store that holds
// keys keys, the target among them, and others records that are no keys.
// The backend sees the store through a prefix, as it does in the server,
// where the records of every other subsystem are in the same store.
func newNamedKeyStore(b testing.TB, keys, others int) *SoftwareBackend {
	b.Helper()
	ctx := context.Background()
	store, err := file.New(b.TempDir())
	if err != nil {
		b.Fatalf("file.New: %v", err)
	}
	// The prefix below does not close the store it is a view of.
	b.Cleanup(func() {
		if err := store.Close(); err != nil {
			b.Errorf("close the file store: %v", err)
		}
	})
	for i := range others {
		if err := store.Put(ctx, fmt.Sprintf("others/%d", i), make([]byte, 512)); err != nil {
			b.Fatalf("Put: %v", err)
		}
	}
	view, err := storage.NewPrefixBackend(store, "software/")
	if err != nil {
		b.Fatalf("NewPrefixBackend: %v", err)
	}
	created, err := NewBackend(&Config{KeyStorage: view})
	if err != nil {
		b.Fatalf("NewBackend: %v", err)
	}
	be := created.(*SoftwareBackend)
	b.Cleanup(func() {
		if err := be.Close(); err != nil {
			b.Errorf("Close: %v", err)
		}
	})
	if err := createStoredNamedKeys(ctx, be, keys); err != nil {
		b.Fatal(err)
	}
	return be
}

// TestNewNamedKeyStoreCloses checks that the file store is closed with the
// test or benchmark it was opened for.
func TestNewNamedKeyStoreCloses(t *testing.T) {
	ctx := context.Background()
	var view storage.Backend
	t.Run("open", func(t *testing.T) {
		view = newNamedKeyStore(t, 1, 0).storage
		if _, err := view.List(ctx, ""); err != nil {
			t.Fatalf("List while open: %v", err)
		}
	})
	if _, err := view.List(ctx, ""); !errors.Is(err, storage.ErrClosed) {
		t.Errorf("List after the cleanup: error = %v, want %v", err, storage.ErrClosed)
	}
}

// resolveNamedKey returns the attributes of the key cn from the listing.
func resolveNamedKey(ctx context.Context, be *SoftwareBackend, cn string) (*types.KeyAttributes, error) {
	keys, err := be.ListKeys(ctx)
	if err != nil {
		return nil, err
	}
	for _, attrs := range keys {
		if attrs.CN == cn {
			return attrs, nil
		}
	}
	return nil, backend.ErrKeyNotFound
}

func signNamedKey(ctx context.Context, be *SoftwareBackend) error {
	attrs, err := resolveNamedKey(ctx, be, namedKeyTarget)
	if err != nil {
		return err
	}
	signer, err := be.Signer(ctx, attrs)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(namedKeyTarget))
	_, err = signer.Sign(rand.Reader, digest[:], crypto.SHA256)
	return err
}

func getNamedKey(ctx context.Context, be *SoftwareBackend) error {
	attrs, err := resolveNamedKey(ctx, be, namedKeyTarget)
	if err != nil {
		return err
	}
	_, err = be.GetKey(ctx, attrs)
	return err
}

func listNamedKeys(ctx context.Context, be *SoftwareBackend) error {
	_, err := be.ListKeys(ctx)
	return err
}

// namedKeyWaitMetric is the unit of the time one caller waits for one operation:
// the mean, over every call of every caller, of the time from the call to its
// return. ns/op beside it is the time of the whole group for one operation of
// each caller, paced by the slowest caller. With one caller the two differ
// only by what the benchmark does around the calls.
const namedKeyWaitMetric = "wait-ns/op"

// timeNamedKeyCallers runs op n times from each of callers goroutines at once and
// returns the sum of the times the single calls took. Each caller adds up its
// own times and hands them over after its last call, so the callers share
// nothing while they are measured.
func timeNamedKeyCallers(callers, n int, op func(caller int) error) (time.Duration, error) {
	waits := make([]time.Duration, callers)
	failures := make([]error, callers)
	var wg sync.WaitGroup
	for c := range callers {
		wg.Go(func() {
			var wait time.Duration
			for range n {
				start := time.Now()
				err := op(c)
				wait += time.Since(start)
				if err != nil {
					failures[c] = err
					return
				}
			}
			waits[c] = wait
		})
	}
	wg.Wait()
	var total time.Duration
	for _, wait := range waits {
		total += wait
	}
	return total, errors.Join(failures...)
}

// reportNamedKeyWait reports total, the time all calls took together, as the time
// of one of the b.N calls of each of callers callers.
func reportNamedKeyWait(b *testing.B, total time.Duration, callers int) {
	b.Helper()
	b.ReportMetric(float64(total.Nanoseconds())/float64(callers*b.N), namedKeyWaitMetric)
}

// runNamedKeyCallers runs op b.N times from each of callers goroutines and
// reports namedKeyWaitMetric beside ns/op.
func runNamedKeyCallers(b *testing.B, be *SoftwareBackend, callers int, op func(context.Context, *SoftwareBackend) error) {
	b.Helper()
	ctx := context.Background()
	b.ResetTimer()
	total, err := timeNamedKeyCallers(callers, b.N, func(int) error { return op(ctx, be) })
	b.StopTimer()
	if err != nil {
		b.Fatal(err)
	}
	reportNamedKeyWait(b, total, callers)
}

// writeKeysMeanwhile creates and deletes a key over and over until the
// returned function is called. The key count of the store stays the same.
func writeKeysMeanwhile(b *testing.B, be *SoftwareBackend) func() {
	b.Helper()
	ctx := context.Background()
	var stop atomic.Bool
	var wg sync.WaitGroup
	wg.Go(func() {
		for !stop.Load() {
			attrs := namedKeyAttrs(namedKeyWriter, 0)
			if err := createNamedKey(ctx, be, attrs); err != nil {
				b.Errorf("create meanwhile: %v", err)
				return
			}
			if err := be.DeleteKey(ctx, attrs); err != nil {
				b.Errorf("delete meanwhile: %v", err)
				return
			}
		}
	})
	return func() {
		stop.Store(true)
		wg.Wait()
	}
}

// BenchmarkNamedKey measures the listing and the sign, get and delete of one
// named key against the number of keys and of other records in the store.
func BenchmarkNamedKey(b *testing.B) {
	for _, size := range []struct{ keys, others int }{
		{10, 0}, {100, 0}, {1000, 0}, {3000, 0}, {100, 3000},
	} {
		b.Run(fmt.Sprintf("keys=%d/others=%d", size.keys, size.others), func(b *testing.B) {
			be := newNamedKeyStore(b, size.keys, size.others)
			ops := []struct {
				name string
				run  func(context.Context, *SoftwareBackend) error
			}{{"list", listNamedKeys}, {"sign", signNamedKey}, {"get", getNamedKey}}
			for _, op := range ops {
				b.Run(op.name+"/callers=1", func(b *testing.B) {
					runNamedKeyCallers(b, be, 1, op.run)
				})
				b.Run(fmt.Sprintf("%s/callers=%d", op.name, namedKeyCallers), func(b *testing.B) {
					runNamedKeyCallers(b, be, namedKeyCallers, op.run)
				})
				b.Run(op.name+"/writer", func(b *testing.B) {
					stop := writeKeysMeanwhile(b, be)
					defer stop()
					runNamedKeyCallers(b, be, 1, op.run)
				})
			}
			b.Run("delete/callers=1", func(b *testing.B) { benchmarkDeleteNamedKey(b, be, size.keys, 1) })
			b.Run(fmt.Sprintf("delete/callers=%d", namedKeyCallers), func(b *testing.B) {
				benchmarkDeleteNamedKey(b, be, size.keys, namedKeyCallers)
			})
			b.Run("delete/writer", func(b *testing.B) {
				stop := writeKeysMeanwhile(b, be)
				defer stop()
				benchmarkDeleteNamedKey(b, be, size.keys, 1)
			})
		})
	}
}

// checkNamedKeyCount fails unless the store holds want keys, the one of
// writeKeysMeanwhile not counted.
func checkNamedKeyCount(ctx context.Context, be *SoftwareBackend, want int) error {
	listed, err := be.ListKeys(ctx)
	if err != nil {
		return err
	}
	got := 0
	for _, attrs := range listed {
		if attrs.CN != namedKeyWriter {
			got++
		}
	}
	if got != want {
		return fmt.Errorf("the store holds %d keys, want %d", got, want)
	}
	return nil
}

// deleteStoredNamedKeys has each of callers callers delete one key of a store
// of keys keys, caller c key c, and returns the sum of the times they took.
func deleteStoredNamedKeys(ctx context.Context, be *SoftwareBackend, keys, callers int) (time.Duration, error) {
	if keys < callers {
		return 0, fmt.Errorf("a store of %d keys has no key for each of %d callers", keys, callers)
	}
	return timeNamedKeyCallers(callers, 1, func(caller int) error {
		attrs, err := resolveNamedKey(ctx, be, storedNamedKeyAttrs(caller).CN)
		if err != nil {
			return err
		}
		return be.DeleteKey(ctx, attrs)
	})
}

// benchmarkDeleteNamedKey deletes one named key per caller and iteration from
// a store that holds keys keys when a round starts, the one of
// writeKeysMeanwhile not counted. The deleted keys are among those keys, so
// the store shrinks during the round, by one key for each caller; they are
// created again between the rounds with the timer stopped. It reports
// namedKeyWaitMetric beside ns/op, which is the time of a round.
func benchmarkDeleteNamedKey(b *testing.B, be *SoftwareBackend, keys, callers int) {
	b.Helper()
	ctx := context.Background()
	if err := checkNamedKeyCount(ctx, be, keys); err != nil {
		b.Fatal(err)
	}
	var total time.Duration
	b.ResetTimer()
	for range b.N {
		wait, err := deleteStoredNamedKeys(ctx, be, keys, callers)
		b.StopTimer()
		if err != nil {
			b.Fatal(err)
		}
		total += wait
		if err := createStoredNamedKeys(ctx, be, callers); err != nil {
			b.Fatal(err)
		}
		b.StartTimer()
	}
	b.StopTimer()
	if err := checkNamedKeyCount(ctx, be, keys); err != nil {
		b.Fatal(err)
	}
	reportNamedKeyWait(b, total, callers)
}

// TestReportNamedKeyWait checks that the reported wait is the total divided by
// the number of calls, which is the callers times the iterations.
func TestReportNamedKeyWait(t *testing.T) {
	const (
		callers    = 4
		iterations = 3
		total      = 6000 * time.Nanosecond
		want       = 500.0
	)
	// A fixed number of iterations makes the divisor known and the run short.
	benchtime := flag.Lookup("test.benchtime")
	before := benchtime.Value.String()
	if err := benchtime.Value.Set(fmt.Sprintf("%dx", iterations)); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := benchtime.Value.Set(before); err != nil {
			t.Errorf("restore the benchmark time %q: %v", before, err)
		}
	})
	result := testing.Benchmark(func(b *testing.B) { reportNamedKeyWait(b, total, callers) })
	if result.N != iterations {
		t.Fatalf("the benchmark ran %d iterations, want %d", result.N, iterations)
	}
	got, ok := result.Extra[namedKeyWaitMetric]
	if !ok {
		t.Fatalf("no %s in the reported metrics %v", namedKeyWaitMetric, result.Extra)
	}
	if got != want {
		t.Errorf("%v for %d callers and %d iterations = %v %s, want %v",
			total, callers, iterations, got, namedKeyWaitMetric, want)
	}
}

// TestDeleteStoredNamedKeys checks that the keys the callers delete are among
// the advertised ones.
func TestDeleteStoredNamedKeys(t *testing.T) {
	const keys = 10
	ctx := context.Background()
	be := newNamedKeyStore(t, keys, 0)
	for _, callers := range []int{1, namedKeyCallers} {
		if err := checkNamedKeyCount(ctx, be, keys); err != nil {
			t.Fatalf("callers=%d, before the round: %v", callers, err)
		}
		if _, err := deleteStoredNamedKeys(ctx, be, keys, callers); err != nil {
			t.Fatal(err)
		}
		if err := checkNamedKeyCount(ctx, be, keys-callers); err != nil {
			t.Fatalf("callers=%d, after the round: %v", callers, err)
		}
		if err := createStoredNamedKeys(ctx, be, callers); err != nil {
			t.Fatal(err)
		}
	}
	if err := checkNamedKeyCount(ctx, be, keys); err != nil {
		t.Fatalf("after the last round: %v", err)
	}
}

// TestDeleteStoredNamedKeysRefusesSmallStore checks that a store with fewer keys
// than callers is refused with both numbers, before any key is deleted.
func TestDeleteStoredNamedKeysRefusesSmallStore(t *testing.T) {
	const keys = namedKeyCallers - 1
	ctx := context.Background()
	be := newNamedKeyStore(t, keys, 0)
	_, err := deleteStoredNamedKeys(ctx, be, keys, namedKeyCallers)
	if err == nil {
		t.Error("a store with fewer keys than callers was accepted")
	} else {
		for _, number := range []string{fmt.Sprintf("%d keys", keys), fmt.Sprintf("%d callers", namedKeyCallers)} {
			if !strings.Contains(err.Error(), number) {
				t.Errorf("error %q does not name %q", err, number)
			}
		}
	}
	for i := range keys {
		cn := storedNamedKeyAttrs(i).CN
		if _, err := resolveNamedKey(ctx, be, cn); err != nil {
			t.Errorf("key %s after the refusal: %v", cn, err)
		}
	}
}

// TestTimeNamedKeyCallers checks that the callers are timed one by one: caller c
// takes c+1 ms for a call, so the group takes 8 ms for a round and the sum of
// the single waits of a round is 36 ms, on the clock of the bubble.
func TestTimeNamedKeyCallers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		const rounds = 3
		start := time.Now()
		total, err := timeNamedKeyCallers(8, rounds, func(caller int) error {
			time.Sleep(time.Duration(caller+1) * time.Millisecond)
			return nil
		})
		if err != nil {
			t.Fatal(err)
		}
		if group := time.Since(start); group != rounds*8*time.Millisecond {
			t.Errorf("the group took %v, want %v", group, rounds*8*time.Millisecond)
		}
		if want := rounds * 36 * time.Millisecond; total != want {
			t.Errorf("the calls took %v together, want %v", total, want)
		}
	})
	failure := errors.New("refused")
	if _, err := timeNamedKeyCallers(2, 1, func(caller int) error {
		if caller == 1 {
			return failure
		}
		return nil
	}); !errors.Is(err, failure) {
		t.Errorf("error = %v, want %v", err, failure)
	}
}
