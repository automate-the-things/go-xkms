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

package symmetric

import (
	"context"
	"errors"
	"fmt"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// errScanStopped is the failure scanStorage ends a scan with.
var errScanStopped = errors.New("scan stopped")

// scanStorage counts single-record reads and, when stopAfter is set, ends
// every scan with errScanStopped after that many records.
type scanStorage struct {
	storage.Backend
	gets      atomic.Int32
	stopAfter int
}

func (c *scanStorage) Get(ctx context.Context, key string) ([]byte, error) {
	c.gets.Add(1)
	return c.Backend.Get(ctx, key)
}

func (c *scanStorage) Scan(ctx context.Context, prefix string, fn func(key string, value []byte) error) error {
	seen := 0
	return c.Backend.Scan(ctx, prefix, func(key string, value []byte) error {
		if c.stopAfter > 0 && seen == c.stopAfter {
			return errScanStopped
		}
		seen++
		return fn(key, value)
	})
}

// newScanBackend returns a backend over a scanStorage that holds n keys.
func newScanBackend(t *testing.T, n int) (*Backend, *scanStorage) {
	t.Helper()
	store := &scanStorage{Backend: storage.New()}
	created, err := NewBackend(&Config{KeyStorage: store})
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	be := created.(*Backend)
	for i := range n {
		if _, err := be.GenerateSymmetricKey(context.Background(), &types.KeyAttributes{
			CN:                 fmt.Sprintf("list-scan-%d", i),
			KeyType:            backend.KEY_TYPE_SECRET,
			StoreType:          backend.STORE_SW,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
			Exportable:         i%2 == 0,
		}); err != nil {
			t.Fatalf("GenerateSymmetricKey: %v", err)
		}
	}
	return be, store
}

// requireListed fails unless keys are the n keys of newScanBackend, each with
// the Exportable flag only its metadata record holds.
func requireListed(t *testing.T, keys []*types.KeyAttributes, n int) {
	t.Helper()
	if len(keys) != n {
		t.Fatalf("ListKeys returned %d keys, want %d", len(keys), n)
	}
	for _, key := range keys {
		var i int
		if _, err := fmt.Sscanf(key.CN, "list-scan-%d", &i); err != nil {
			t.Fatalf("unexpected key %q: %v", key.CN, err)
		}
		if want := i%2 == 0; key.Exportable != want {
			t.Errorf("key %s: Exportable = %v, want %v", key.CN, key.Exportable, want)
		}
	}
}

// TestListKeys_ReadsMetadataInOneScan lists a store of many keys: the listing
// must not read the records one by one, because each read of the qrdb store is
// audited and waits for a disk sync (#4159).
func TestListKeys_ReadsMetadataInOneScan(t *testing.T) {
	const n = 40
	be, store := newScanBackend(t, n)

	store.gets.Store(0)
	keys, err := be.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	requireListed(t, keys, n)
	if got := store.gets.Load(); got != 0 {
		t.Errorf("ListKeys made %d single reads for %d keys, want 0", got, n)
	}
}

// TestListKeys_ScanStopsEarly lists over a store whose scan fails partway: the
// records it did not reach are read on their own and no key is lost.
func TestListKeys_ScanStopsEarly(t *testing.T) {
	const n, reached = 10, 4
	be, store := newScanBackend(t, n)

	store.stopAfter = reached
	store.gets.Store(0)
	keys, err := be.ListKeys(context.Background())
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	requireListed(t, keys, n)
	if got := store.gets.Load(); got != n-reached {
		t.Errorf("ListKeys made %d single reads, want %d", got, n-reached)
	}
}
