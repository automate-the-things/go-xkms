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

	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// guardedBatchKVStoreAdapter is the adapter over a backend that offers the
// single-key guarded verbs and a guarded multi-key batch
// (storage.GuardedBatcher). It satisfies go-qrdb's
// kvstore.MultiGuardedBatchKVStore, the capability a DAO unit of work
// detects by type assertion to commit several records in one step: without
// it the unit of work refuses the store rather than write the records one at
// a time.
type guardedBatchKVStoreAdapter struct {
	*atomicKVStoreAdapter

	batcher storage.GuardedBatcher
}

var _ kvstore.MultiGuardedBatchKVStore = (*guardedBatchKVStoreAdapter)(nil)

// PutAllIfUnchanged applies every write in one commit, and only while
// guardKey still holds guardValue (a nil guardValue requires the key to be
// absent).
func (a *guardedBatchKVStoreAdapter) PutAllIfUnchanged(ctx context.Context, guardKey string, guardValue []byte, writes []qrdbsdk.KVWrite) (bool, error) {
	return a.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: guardKey, Value: guardValue}}, writes)
}

// PutAllIfAllUnchanged applies every write in one commit, and only while
// every guard holds. It reports false with a nil error, having written
// nothing, when a guard did not hold.
func (a *guardedBatchKVStoreAdapter) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	applied, err := a.batcher.PutAllIfAllUnchanged(ctx, guards, writes)
	if err != nil {
		key := ""
		if len(writes) > 0 {
			key = writes[0].Key
		}
		return false, &PutError{Key: key, Err: err}
	}
	return applied, nil
}
