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

package truststore

import (
	"bytes"
	"context"
	"errors"
	"fmt"

	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// errGuardNotHeld is the cause of a guarded write made without the write
// guard, or after the holder's guard record has changed.
var errGuardNotHeld = errors.New("trust-root write guard is not held")

// fenceKey is the context key of the holder's guard record (lockWrites):
// the raw key and the exact bytes the holder stored.
type fenceKey struct{}

// fencedStore commits each batch only while the holder's guard record
// still holds exactly what the holder stored: a writer whose lease passed
// and whose guard another writer took over commits nothing.
type fencedStore struct {
	kvstore.MultiGuardedBatchKVStore
	fence kvstore.Guard
}

// PutAllIfAllUnchanged applies writes only while every guard and the
// holder's guard record hold.
func (f *fencedStore) PutAllIfAllUnchanged(ctx context.Context, guards []kvstore.Guard, writes []kvstore.KV) (bool, error) {
	all := append(append(make([]kvstore.Guard, 0, len(guards)+1), guards...), f.fence)
	return f.MultiGuardedBatchKVStore.PutAllIfAllUnchanged(ctx, all, writes)
}

// PutAllIfUnchanged applies writes only while guardKey holds guardValue
// and the holder's guard record holds.
func (f *fencedStore) PutAllIfUnchanged(ctx context.Context, guardKey string, guardValue []byte, writes []kvstore.KV) (bool, error) {
	return f.PutAllIfAllUnchanged(ctx, []kvstore.Guard{{Key: guardKey, Value: guardValue}}, writes)
}

// keyCapture records the raw keys of a batch and applies nothing: it
// learns the raw key a DAO stores an entity under.
type keyCapture struct {
	kvstore.MultiGuardedBatchKVStore
	keys []string
}

// PutAllIfAllUnchanged records the keys of writes and applies nothing.
func (c *keyCapture) PutAllIfAllUnchanged(_ context.Context, _ []kvstore.Guard, writes []kvstore.KV) (bool, error) {
	for _, w := range writes {
		c.keys = append(c.keys, w.Key)
	}
	return false, nil
}

// entityKey returns the raw key d stores entity under.
func entityKey[E qrdbsdk.Entity](d qrdbsdk.GenericDAO[E], entity E) (string, error) {
	capture := &keyCapture{}
	uow := qrdbsdk.NewDAOUnitOfWork(capture)
	if err := qrdbsdk.RegisterDAOSave(uow, d, entity); err != nil {
		uow.Rollback()
		return "", err
	}
	_ = uow.Commit(context.Background())
	if len(capture.keys) != 1 {
		return "", fmt.Errorf("trust-root write guard: %d raw keys for one record", len(capture.keys))
	}
	return capture.keys[0], nil
}

// holdFence reads the holder's guard record as stored and returns ctx
// carrying it, so the holder's writes commit only while it still holds.
func (s *DAOStore) holdFence(ctx context.Context, holder string) (context.Context, error) {
	if s.batch == nil {
		return nil, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: errors.New("trust-root store: the storage applies no guarded batch")}
	}
	value, err := s.batch.Get(ctx, s.guardKey)
	if err != nil {
		return nil, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust-root write guard: %w", err)}
	}
	if value == nil || !bytes.Contains(value, []byte(holder)) {
		return nil, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: errGuardNotHeld}
	}
	return context.WithValue(ctx, fenceKey{}, kvstore.Guard{Key: s.guardKey, Value: value}), nil
}

// saveGuarded saves entities through d in one batch that commits only
// while the write guard ctx holds is still the holder's: nothing is
// written once another writer has taken the guard over. A batch the guard
// refused returns ErrStoreConflict.
func saveGuarded[E qrdbsdk.Entity](ctx context.Context, s *DAOStore, d qrdbsdk.GenericDAO[E], entities ...E) error {
	fence, ok := ctx.Value(fenceKey{}).(kvstore.Guard)
	if !ok || s.batch == nil {
		return &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: errGuardNotHeld}
	}
	if len(entities) == 0 {
		return nil
	}
	uow := qrdbsdk.NewDAOUnitOfWork(&fencedStore{MultiGuardedBatchKVStore: s.batch, fence: fence})
	for _, entity := range entities {
		if err := qrdbsdk.RegisterDAOSave(uow, d, entity); err != nil {
			uow.Rollback()
			return &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: err}
		}
	}
	if err := uow.Commit(ctx); err != nil {
		if errors.Is(err, qrdbsdk.ErrKVNotApplied) {
			return ErrStoreConflict
		}
		return &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: err}
	}
	return nil
}
