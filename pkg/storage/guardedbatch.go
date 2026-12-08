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

package storage

import (
	"context"
	"errors"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// ErrGuardedBatchUnsupported is returned when a guarded batch is requested of
// a backend (or a wrapper over one) that does not implement GuardedBatcher.
var ErrGuardedBatchUnsupported = errors.New("storage: backend does not support guarded batches")

// GuardedBatcher is implemented by a backend that applies several writes as
// one commit, only while every guard holds. go-qrdb's barrier credential
// store keeps a credential's value, version history and metadata in separate
// keys and writes them together through this primitive.
type GuardedBatcher interface {
	// PutAllIfAllUnchanged applies every write in one commit, and only while
	// every guard's key still holds its expected value. A nil Guard.Value
	// requires the key to be absent; a non-nil Value requires the key to be
	// present and hold exactly Value. When a guard does not hold it reports
	// false with a nil error, having written nothing.
	PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error)
}
