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
	"bytes"
	"context"
	"runtime"
	"sync/atomic"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/backend"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

// nestedLockDeadline bounds each wait of a nested-lock test. It only turns a
// deadlock into a failure with a message; no order depends on it.
const nestedLockDeadline = 20 * time.Second

// gatedStorage parks the first Get after arm: it closes entered and waits for
// release, so a test can hold a backend method inside its storage read.
type gatedStorage struct {
	storage.Backend
	armed   atomic.Bool
	entered chan struct{}
	release chan struct{}
}

func (g *gatedStorage) Get(ctx context.Context, key string) ([]byte, error) {
	if g.armed.CompareAndSwap(true, false) {
		close(g.entered)
		<-g.release
	}
	return g.Backend.Get(ctx, key)
}

// TestExportKey_CompletesWhileImportKeyWaits holds ExportKey inside its
// storage read, where it has the read lock, and lets an ImportKey ask for the
// write lock. ExportKey must still finish: a second read lock taken after
// that point waits for the writer, which waits for the first one.
func TestExportKey_CompletesWhileImportKeyWaits(t *testing.T) {
	ctx := context.Background()
	gate := &gatedStorage{
		Backend: storage.New(),
		entered: make(chan struct{}),
		release: make(chan struct{}),
	}
	created, err := NewBackend(&Config{KeyStorage: gate})
	if err != nil {
		t.Fatalf("NewBackend: %v", err)
	}
	be := created.(*SoftwareBackend)

	newAttrs := func(cn string) *types.KeyAttributes {
		return &types.KeyAttributes{
			CN:                 cn,
			KeyType:            backend.KEY_TYPE_SECRET,
			StoreType:          backend.STORE_SW,
			SymmetricAlgorithm: types.SymmetricAES256GCM,
			Exportable:         true,
		}
	}
	const algorithm = backend.WrappingAlgorithmRSAES_OAEP_SHA_256

	exported := newAttrs("nested-lock-export")
	key, err := be.GenerateSymmetricKey(ctx, exported)
	if err != nil {
		t.Fatalf("GenerateSymmetricKey: %v", err)
	}
	want, err := key.Raw()
	if err != nil {
		t.Fatalf("Raw: %v", err)
	}

	imported := newAttrs("nested-lock-import")
	params, err := be.GetImportParameters(ctx, imported, algorithm)
	if err != nil {
		t.Fatalf("GetImportParameters: %v", err)
	}
	importMaterial, err := be.WrapKey(ctx, bytes.Repeat([]byte{0x42}, 32), params)
	if err != nil {
		t.Fatalf("WrapKey: %v", err)
	}

	type exportResult struct {
		wrapped *backend.WrappedKeyMaterial
		err     error
	}
	gate.armed.Store(true)
	exportDone := make(chan exportResult, 1)
	go func() {
		wrapped, err := be.ExportKey(ctx, exported, algorithm)
		exportDone <- exportResult{wrapped, err}
	}()
	select {
	case <-gate.entered:
	case res := <-exportDone:
		t.Fatalf("ExportKey returned before its storage read was held: %v", res.err)
	case <-time.After(nestedLockDeadline):
		t.Fatal("ExportKey never reached its storage read")
	}

	importDone := make(chan error, 1)
	go func() { importDone <- be.ImportKey(ctx, imported, importMaterial) }()

	// A read lock is refused only once the writer has asked for the lock.
	for deadline := time.Now().Add(nestedLockDeadline); be.mu.TryRLock(); runtime.Gosched() {
		be.mu.RUnlock()
		if time.Now().After(deadline) {
			close(gate.release)
			t.Fatal("ImportKey never asked for the write lock")
		}
	}
	close(gate.release)

	// Close is not deferred: it takes the write lock, and would hang the
	// test instead of letting it fail when these two are deadlocked.
	var res exportResult
	select {
	case res = <-exportDone:
	case <-time.After(nestedLockDeadline):
		t.Fatal("deadlock: ExportKey took the read lock again while ImportKey waited for the write lock")
	}
	if res.err != nil {
		t.Fatalf("ExportKey: %v", res.err)
	}
	select {
	case err := <-importDone:
		if err != nil {
			t.Fatalf("ImportKey: %v", err)
		}
	case <-time.After(nestedLockDeadline):
		t.Fatal("ImportKey did not finish after ExportKey released the read lock")
	}

	got, err := be.UnwrapKey(ctx, res.wrapped, &backend.ImportParameters{Algorithm: algorithm})
	if err != nil {
		t.Fatalf("UnwrapKey of the exported key: %v", err)
	}
	if !bytes.Equal(got, want) {
		t.Error("the exported key does not unwrap to the stored key")
	}
	if err := be.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
}
