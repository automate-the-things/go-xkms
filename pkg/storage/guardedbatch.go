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

	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
)

// ErrGuardedBatchUnsupported is returned when a backend cannot apply a
// guarded multi-key batch atomically.
var ErrGuardedBatchUnsupported = errors.New("storage: backend has no atomic guarded batch")

// BatchGuard is one condition of a guarded batch: a nil Value requires Key to
// be absent; a non-nil Value requires Key to be present and hold exactly Value.
type BatchGuard = kvstore.Guard

// BatchWrite is one write of a guarded batch: a put of Value, or a delete of
// Key when Delete is true.
type BatchWrite = kvstore.KV

// GuardedBatcher is an OPTIONAL Backend capability, discovered by type
// assertion: an atomic multi-key batch guarded on every guard's current bytes.
type GuardedBatcher interface {
	// PutAllIfAllUnchanged applies every write as one atomic step, and only
	// while every guard holds.
	//
	// applied=false with a nil error means at least one guard did not hold and
	// nothing was written. A non-nil error means the outcome is unknown.
	//
	// Only a backend that can apply the whole batch atomically implements it;
	// one that cannot must not, and callers fail closed on its absence: writing
	// one key at a time, or checking the guards before writing, is never a
	// substitute.
	PutAllIfAllUnchanged(ctx context.Context, guards []BatchGuard, writes []BatchWrite) (applied bool, err error)
}
