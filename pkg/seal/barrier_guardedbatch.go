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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// PutAllIfAllUnchanged implements storage.GuardedBatcher on the barrier
// adapter: guards are compared on PLAINTEXT and every write is encrypted by
// the Barrier, which hands the base one atomic batch through
// guardedBatchStorageBackend. A base without storage.GuardedBatcher is
// refused by guardedStorageBackend.PutAllIfAllUnchanged, so the batch never
// runs as a loop of independent writes.
func (b *BarrierBackend) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	return b.Barrier.PutAllIfAllUnchanged(ctx, guards, writes)
}

// PutAllIfAllUnchanged refuses the guarded batch of a base without
// storage.GuardedBatcher with storage.GuardedBatchUnsupportedError, which
// matches the SDK's ErrKVAtomicWriteUnsupported that its probe reads as "this
// store cannot". guardedBatchStorageBackend overrides it for a capable base.
func (g guardedStorageBackend) PutAllIfAllUnchanged(context.Context, []qrdbsdk.KVGuard, []qrdbsdk.KVWrite) (bool, error) {
	return false, &storage.GuardedBatchUnsupportedError{Err: storage.ErrGuardedBatchUnsupported}
}
