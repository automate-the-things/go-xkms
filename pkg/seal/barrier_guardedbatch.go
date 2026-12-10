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
)

// PutAllIfAllUnchanged implements storage.GuardedBatcher on the barrier
// adapter: guards are compared on PLAINTEXT and every write is encrypted by
// the Barrier, which hands the base one atomic batch through
// guardedBatchStorageBackend. A base without storage.GuardedBatcher has no
// such method under the Barrier, so go-qrdb refuses the batch rather than
// running it as a loop of independent writes.
func (b *BarrierBackend) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	return b.Barrier.PutAllIfAllUnchanged(ctx, guards, writes)
}
