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

// ErrGuardedBatchUnsupported is returned when a guarded multi-key batch is
// requested of a backend (or a wrapper over one) that does not implement
// GuardedBatcher.
var ErrGuardedBatchUnsupported = errors.New("storage: backend does not support guarded batches")

// GuardedBatcher is the optional capability of a backend that applies
// several writes in one atomic commit, and only while every guard holds.
// The seal barrier needs it for the writes that span more than one key,
// such as a versioned credential's value and its metadata record. A caller
// that needs the guarantee type-asserts for it; it never degrades to
// checking the guards and then writing one key at a time.
type GuardedBatcher interface {
	// PutAllIfAllUnchanged applies every write in one commit, and only
	// while every guard's key still holds its value: a nil guard value
	// requires the key to be absent, any other value requires it to be
	// present and equal. It reports false with a nil error, having
	// written nothing, when a guard did not hold.
	PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error)
}
