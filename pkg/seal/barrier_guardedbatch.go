// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

package seal

import (
	"context"

	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// guardedBatchUnsupportedError is the SDK's guarded-batch refusal. sdk/go
// does not re-export it, and go-xkms tests must not import go-qrdb pkg/*
// (docs/18 V40), so this package's tests name it through this alias.
type guardedBatchUnsupportedError = kvstore.GuardedBatchUnsupportedError

// PutAllIfAllUnchanged forwards go-qrdb's guarded batch from the Barrier to
// the xkms backend. The Barrier has already read and decrypted each guard
// key, so the guards arriving here carry the exact stored CIPHERTEXT, and the
// writes are already encrypted; the backend's own atomic batch then decides.
//
// A backend without storage.GuardedBatcher is refused with go-qrdb's
// GuardedBatchUnsupportedError, the error kvstore.ProbeGuardedBatch reads as
// "this store cannot", so the SDK fails closed instead of running the batch
// as a loop of independent writes.
func (g guardedStorageBackend) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	gb, ok := g.Backend.(storage.GuardedBatcher)
	if !ok {
		return false, &guardedBatchUnsupportedError{Err: storage.ErrGuardedBatchUnsupported}
	}
	sg := make([]storage.Guard, len(guards))
	for i, gd := range guards {
		sg[i] = storage.Guard{Key: gd.Key, Value: gd.Value}
	}
	sw := make([]storage.KV, len(writes))
	for i, w := range writes {
		sw[i] = storage.KV{Key: w.Key, Value: w.Value, Delete: w.Delete}
	}
	return gb.PutAllIfAllUnchanged(ctx, sg, sw)
}

// PutAllIfAllUnchanged implements storage.GuardedBatcher on the barrier
// adapter: guards are compared on PLAINTEXT and every write is encrypted by
// the Barrier, which hands the base one atomic batch (see the forward above).
func (b *BarrierBackend) PutAllIfAllUnchanged(ctx context.Context, guards []storage.Guard, writes []storage.KV) (bool, error) {
	kg := make([]qrdbsdk.KVGuard, len(guards))
	for i, g := range guards {
		kg[i] = qrdbsdk.KVGuard{Key: g.Key, Value: g.Value}
	}
	kw := make([]qrdbsdk.KVWrite, len(writes))
	for i, w := range writes {
		kw[i] = qrdbsdk.KVWrite{Key: w.Key, Value: w.Value, Delete: w.Delete}
	}
	return b.Barrier.PutAllIfAllUnchanged(ctx, kg, kw)
}
