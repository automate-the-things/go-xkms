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

package kvadapter

import (
	"context"
	"errors"

	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
)

// guardedBatchUnsupportedError and probeGuardedBatch are the SDK's
// guarded-batch refusal and capability probe. sdk/go does not re-export
// them, and go-xkms tests must not import go-qrdb pkg/* (docs/18 V40), so
// this package's tests reach them through these names.
type guardedBatchUnsupportedError = kvstore.GuardedBatchUnsupportedError

var probeGuardedBatch = kvstore.ProbeGuardedBatch

// guardedBatchKVStoreAdapter adds go-qrdb's MultiGuardedBatchKVStore to the
// atomic adapter. New returns it only for a backend with guarded writes that
// also implements storage.GuardedBatcher, so the DAO layer never receives a
// store that claims the batch by type and has no atomic batch behind it.
type guardedBatchKVStoreAdapter struct {
	*atomicKVStoreAdapter

	batcher storage.GuardedBatcher
}

// PutAllIfAllUnchanged implements qrdbsdk.MultiGuardedBatchKVStore. A run-time
// refusal of the capability is reported as kvstore.GuardedBatchUnsupportedError,
// which kvstore.ProbeGuardedBatch reads as "this store cannot".
func (a *guardedBatchKVStoreAdapter) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	sg := make([]storage.Guard, len(guards))
	for i, g := range guards {
		sg[i] = storage.Guard{Key: g.Key, Value: g.Value}
	}
	sw := make([]storage.KV, len(writes))
	for i, w := range writes {
		sw[i] = storage.KV{Key: w.Key, Value: w.Value, Delete: w.Delete}
	}
	applied, err := a.batcher.PutAllIfAllUnchanged(ctx, sg, sw)
	if err != nil && (errors.Is(err, storage.ErrGuardedBatchUnsupported) || errors.Is(err, qrdb.ErrTransactionsUnsupported)) {
		return false, &guardedBatchUnsupportedError{Err: err}
	}
	return applied, err
}

// PutAllIfUnchanged implements qrdbsdk.GuardedBatchKVStore: the single-guard
// form of PutAllIfAllUnchanged.
func (a *guardedBatchKVStoreAdapter) PutAllIfUnchanged(ctx context.Context, guardKey string, guardValue []byte, writes []qrdbsdk.KVWrite) (bool, error) {
	return a.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: guardKey, Value: guardValue}}, writes)
}
