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
	"fmt"
	"sync"
	"sync/atomic"
	"testing"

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
func newNamedKeyStore(b *testing.B, keys, others int) *SoftwareBackend {
	b.Helper()
	ctx := context.Background()
	store, err := file.New(b.TempDir())
	if err != nil {
		b.Fatalf("file.New: %v", err)
	}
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
	if err := createNamedKey(ctx, be, namedKeyAttrs(namedKeyTarget, 0)); err != nil {
		b.Fatalf("create the target: %v", err)
	}
	for i := 1; i < keys; i++ {
		if err := createNamedKey(ctx, be, namedKeyAttrs(fmt.Sprintf("bench-%d", i), i)); err != nil {
			b.Fatalf("create key %d: %v", i, err)
		}
	}
	return be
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

// runNamedKeyCallers runs op b.N times from each of callers goroutines, so
// ns/op is the time one caller waits for one operation.
func runNamedKeyCallers(b *testing.B, be *SoftwareBackend, callers int, op func(context.Context, *SoftwareBackend) error) {
	b.Helper()
	ctx := context.Background()
	b.ResetTimer()
	var wg sync.WaitGroup
	for range callers {
		wg.Go(func() {
			for range b.N {
				if err := op(ctx, be); err != nil {
					b.Error(err)
					return
				}
			}
		})
	}
	wg.Wait()
	b.StopTimer()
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
			attrs := namedKeyAttrs("bench-writer", 0)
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
			b.Run("delete/callers=1", func(b *testing.B) { benchmarkDeleteNamedKey(b, be, 1) })
			b.Run(fmt.Sprintf("delete/callers=%d", namedKeyCallers), func(b *testing.B) {
				benchmarkDeleteNamedKey(b, be, namedKeyCallers)
			})
			b.Run("delete/writer", func(b *testing.B) {
				stop := writeKeysMeanwhile(b, be)
				defer stop()
				benchmarkDeleteNamedKey(b, be, 1)
			})
		})
	}
}

// benchmarkDeleteNamedKey deletes one named key per caller and iteration.
// The keys are created between the rounds with the timer stopped.
func benchmarkDeleteNamedKey(b *testing.B, be *SoftwareBackend, callers int) {
	b.Helper()
	ctx := context.Background()
	for range b.N {
		b.StopTimer()
		for c := range callers {
			if err := createNamedKey(ctx, be, namedKeyAttrs(fmt.Sprintf("bench-delete-%d", c), 0)); err != nil {
				b.Fatal(err)
			}
		}
		b.StartTimer()
		var wg sync.WaitGroup
		for c := range callers {
			wg.Go(func() {
				attrs, err := resolveNamedKey(ctx, be, fmt.Sprintf("bench-delete-%d", c))
				if err == nil {
					err = be.DeleteKey(ctx, attrs)
				}
				if err != nil {
					b.Error(err)
				}
			})
		}
		wg.Wait()
	}
}
