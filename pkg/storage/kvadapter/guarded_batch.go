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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
)

// guardedBatchKVStoreAdapter is the atomic adapter for a backend that can also
// apply a guarded multi-key batch (storage.GuardedBatcher). go-qrdb's
// DAOUnitOfWork.Commit discovers that capability by asserting
// MultiGuardedBatchKVStore and refuses a store without it, so, as with
// atomicKVStoreAdapter, New returns this type only when the backend really
// declares the capability.
type guardedBatchKVStoreAdapter struct {
	*atomicKVStoreAdapter

	batcher storage.GuardedBatcher
}

var _ qrdbsdk.MultiGuardedBatchKVStore = (*guardedBatchKVStoreAdapter)(nil)

// PutAllIfAllUnchanged applies every write atomically while every guard holds,
// delegating to the backend. A run-time refusal of the capability is reported
// as storage.GuardedBatchUnsupportedError, which matches
// qrdbsdk.ErrKVAtomicWriteUnsupported, so the SDK's probe reads it as "this
// store cannot".
func (a *guardedBatchKVStoreAdapter) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	applied, err := a.batcher.PutAllIfAllUnchanged(ctx, guards, writes)
	var unsupported *storage.GuardedBatchUnsupportedError
	if errors.As(err, &unsupported) {
		return false, unsupported
	}
	if errors.Is(err, storage.ErrGuardedBatchUnsupported) || errors.Is(err, qrdb.ErrTransactionsUnsupported) {
		return false, &storage.GuardedBatchUnsupportedError{Err: err}
	}
	if err != nil {
		return false, &PutError{Key: firstBatchKey(guards, writes), Err: err}
	}
	return applied, nil
}

// PutAllIfUnchanged is the single-guard form: guardKey must hold guardValue
// (nil = absent) for the writes to be applied.
func (a *guardedBatchKVStoreAdapter) PutAllIfUnchanged(ctx context.Context, guardKey string, guardValue []byte, writes []qrdbsdk.KVWrite) (bool, error) {
	return a.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: guardKey, Value: guardValue}}, writes)
}

// firstBatchKey names a key of the batch for the error wrapper.
func firstBatchKey(guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) string {
	if len(guards) > 0 {
		return guards[0].Key
	}
	if len(writes) > 0 {
		return writes[0].Key
	}
	return ""
}
