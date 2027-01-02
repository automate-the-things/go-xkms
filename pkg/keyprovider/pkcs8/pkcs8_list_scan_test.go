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

package pkcs8

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// errScanStopped is the failure scanStorage ends a scan with.
var errScanStopped = errors.New("scan stopped")

// scanStorage counts single reads of metadata records and, when stopAfter is
// set, ends every scan with errScanStopped after that many records.
type scanStorage struct {
	storage.Backend
	metadataGets atomic.Int32
	stopAfter    int
}

func (c *scanStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if strings.HasPrefix(key, metadataPath("")) {
		c.metadataGets.Add(1)
	}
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

// listScanKeys stores n keys behind a scanStorage that ends a scan after
// stopAfter records (0: never), lists them, and returns how many metadata
// records the listing read one by one.
func listScanKeys(t *testing.T, n, stopAfter int) int32 {
	t.Helper()
	store := &scanStorage{Backend: storage.New()}
	kp, err := NewBackend(&Config{KeyStorage: store, AllowPlaintextKeys: true})
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	ctx := context.Background()
	for i := range n {
		attrs := createEd25519Attrs(fmt.Sprintf("list-scan-%d", i))
		attrs.Exportable = true
		if _, err := kp.GenerateKey(ctx, attrs); err != nil {
			t.Fatalf("GenerateKey: %v", err)
		}
	}

	store.stopAfter = stopAfter
	store.metadataGets.Store(0)
	keys, err := kp.ListKeys(ctx)
	if err != nil {
		t.Fatalf("ListKeys: %v", err)
	}
	if len(keys) != n {
		t.Fatalf("ListKeys returned %d keys, want %d", len(keys), n)
	}
	for _, key := range keys {
		if !key.Exportable {
			t.Errorf("key %s: the metadata record's Exportable flag is lost", key.CN)
		}
	}
	return store.metadataGets.Load()
}

// TestListKeys_ReadsMetadataInOneScan lists a store of many keys: the listing
// must not read the records one by one, because each read of the qrdb store is
// audited and waits for a disk sync (#4159).
func TestListKeys_ReadsMetadataInOneScan(t *testing.T) {
	const n = 40
	if got := listScanKeys(t, n, 0); got != 0 {
		t.Errorf("ListKeys made %d single metadata reads for %d keys, want 0", got, n)
	}
}

// TestListKeys_ScanStopsEarly lists over a store whose scan fails partway: the
// records it did not reach are read on their own and no key is lost.
func TestListKeys_ScanStopsEarly(t *testing.T) {
	const n, reached = 10, 4
	if got := listScanKeys(t, n, reached); got != n-reached {
		t.Errorf("ListKeys made %d single metadata reads, want %d", got, n-reached)
	}
}
