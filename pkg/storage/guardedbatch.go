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

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// GuardedBatcher is the optional capability of a backend that applies several
// writes as ONE atomic step, and only while every guard holds: the shape of
// go-qrdb's MultiGuardedBatchKVStore.PutAllIfAllUnchanged, which go-qrdb's
// DAOUnitOfWork.Commit requires of the store under it (go-qrdb v0.58.7).
//
// A guard with a nil Value requires its key to be absent; a non-nil Value
// requires the key to be present and hold exactly Value, so a non-nil empty
// Value never matches an absent key. applied=false with a nil error means at
// least one guard did not hold and nothing was written; a non-nil error means
// the outcome is unknown.
//
// Like CompareAndSwapper it is detected by type assertion, so only a backend
// that can really apply the batch atomically declares it: a sequential apply
// that could stop half-way is not an implementation.
type GuardedBatcher interface {
	PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (applied bool, err error)
}

// validateGuardedBatch refuses an empty guard or write key before anything is
// read or written, as go-qrdb's own stores do.
func validateGuardedBatch(guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) error {
	for i, g := range guards {
		if g.Key == "" {
			return &qrdbsdk.KVEmptyKeyError{Field: "guard", Index: i}
		}
	}
	for i, w := range writes {
		if w.Key == "" {
			return &qrdbsdk.KVEmptyKeyError{Field: "write", Index: i}
		}
	}
	return nil
}

// PutAllIfAllUnchanged evaluates every guard and applies every write in one
// engine batch, all under writeMu, which every other write of this backend
// also holds, so no writer interleaves between the checks and the commit.
func (b *engineBackend) PutAllIfAllUnchanged(_ context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	if err := validateGuardedBatch(guards, writes); err != nil {
		return false, err
	}

	b.writeMu.Lock()
	defer b.writeMu.Unlock()

	for _, g := range guards {
		exists, err := b.eng.Exists([]byte(g.Key))
		if err != nil {
			return false, mapErr("put-all-if-all-unchanged", g.Key, err)
		}
		if g.Value == nil {
			if exists {
				return false, nil
			}
			continue
		}
		if !exists {
			return false, nil
		}
		current, err := b.eng.Get([]byte(g.Key))
		if err != nil {
			return false, mapErr("put-all-if-all-unchanged", g.Key, err)
		}
		if !bytes.Equal(current, g.Value) {
			return false, nil
		}
	}

	if len(writes) == 0 {
		return true, nil
	}

	batch := b.eng.Batch()
	defer func() { _ = batch.Close() }()
	for _, w := range writes {
		var err error
		if w.Delete {
			err = batch.Delete([]byte(w.Key))
		} else {
			err = batch.Set([]byte(w.Key), w.Value)
		}
		if err != nil {
			_ = batch.Rollback()
			return false, mapErr("put-all-if-all-unchanged", w.Key, err)
		}
	}
	if err := batch.Commit(); err != nil {
		return false, mapErr("put-all-if-all-unchanged", "", err)
	}
	return true, nil
}
