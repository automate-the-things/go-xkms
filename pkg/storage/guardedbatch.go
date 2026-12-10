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
	"bytes"
	"context"
	"errors"

	"github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
)

// ErrGuardedBatchUnsupported is returned by a wrapper whose inner backend
// does not implement GuardedBatcher.
var ErrGuardedBatchUnsupported = errors.New("storage: guarded batch write not supported by backend")

// Guard is one condition of a guarded batch, mirroring go-qrdb's
// kvstore.Guard: a nil Value requires Key to be absent; a non-nil Value
// (an empty slice included) requires Key to be present and hold exactly Value.
// It is defined in pkg/storage/qrdb, which this package imports, so the QRDB
// backend can implement GuardedBatcher without an import cycle.
type Guard = qrdb.Guard

// KV is one write of a guarded batch, mirroring go-qrdb's kvstore.KV: a put
// of Value under Key, or a delete of Key when Delete is set.
type KV = qrdb.KV

// GuardedBatcher is an OPTIONAL capability a Backend may implement: an
// atomic multi-key batch applied only while every guard holds. It is the
// primitive go-qrdb's DAO layer needs to commit an entry and its index
// entries together, fenced against a concurrent writer (go-qrdb
// kvstore.MultiGuardedBatchKVStore). Like CompareAndSwapper it is separate
// from Backend so a backend that cannot provide it is not forced to; a
// caller type-asserts for it.
type GuardedBatcher interface {
	// PutAllIfAllUnchanged applies every write as one atomic batch, and only
	// while EVERY guard holds. applied=false with a nil error is the conflict
	// outcome: at least one guard did not hold and nothing was written. A
	// non-nil error means the outcome is unknown.
	//
	// An implementation MUST be atomic: either every guard holds and every
	// write lands, or nothing is written. A loop of independent writes does
	// not satisfy it.
	PutAllIfAllUnchanged(ctx context.Context, guards []Guard, writes []KV) (applied bool, err error)
}

// GuardHolds reports whether a guard holds against the current state of its
// key: present reports whether the key exists and current is its value.
func GuardHolds(g Guard, current []byte, present bool) bool {
	if g.Value == nil {
		return !present
	}
	return present && bytes.Equal(current, g.Value)
}
