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
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"reflect"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// errGuardNotHeld is the cause of a guarded write made without the write
// guard, or after the holder's guard record has changed.
var errGuardNotHeld = errors.New("trust-root write guard is not held")

// fenceKey is the context key of the holder's guard record (lockWrites):
// the raw key and the exact bytes the holder stored.
type fenceKey struct{}

// fencedStore commits each batch only while the holder's guard record
// still holds exactly what the holder stored, and every record the writer
// judged still holds what it read: a writer whose lease passed and whose
// guard another writer took over commits nothing.
type fencedStore struct {
	qrdbsdk.MultiGuardedBatchKVStore
	fence  qrdbsdk.KVGuard
	judged []qrdbsdk.KVGuard
}

// PutAllIfAllUnchanged applies writes only while every guard, every
// judged record and the holder's guard record hold.
func (f *fencedStore) PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	all := make([]qrdbsdk.KVGuard, 0, len(guards)+len(f.judged)+1)
	all = append(append(append(all, guards...), f.judged...), f.fence)
	return f.MultiGuardedBatchKVStore.PutAllIfAllUnchanged(ctx, all, writes)
}

// PutAllIfUnchanged applies writes only while guardKey holds guardValue
// and the holder's guard record holds.
func (f *fencedStore) PutAllIfUnchanged(ctx context.Context, guardKey string, guardValue []byte, writes []qrdbsdk.KVWrite) (bool, error) {
	return f.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: guardKey, Value: guardValue}}, writes)
}

// keyCapture records the raw keys and values of a batch and applies
// nothing: it learns the raw key a DAO stores an entity under and the
// bytes it stores.
type keyCapture struct {
	qrdbsdk.MultiGuardedBatchKVStore
	writes []qrdbsdk.KVWrite
}

// PutAllIfAllUnchanged records writes and applies nothing.
func (c *keyCapture) PutAllIfAllUnchanged(_ context.Context, _ []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error) {
	c.writes = append(c.writes, writes...)
	return false, nil
}

// entityKV returns the raw key d stores entity under and the bytes it
// stores.
func entityKV[E qrdbsdk.Entity](d qrdbsdk.GenericDAO[E], entity E) (qrdbsdk.KVWrite, error) {
	capture := &keyCapture{}
	uow := qrdbsdk.NewDAOUnitOfWork(capture)
	if err := qrdbsdk.RegisterDAOSave(uow, d, entity); err != nil {
		uow.Rollback()
		return qrdbsdk.KVWrite{}, err
	}
	_ = uow.Commit(context.Background())
	if len(capture.writes) != 1 {
		return qrdbsdk.KVWrite{}, fmt.Errorf("trust-root write guard: %d raw keys for one record", len(capture.writes))
	}
	return capture.writes[0], nil
}

// entityKey returns the raw key d stores entity under.
func entityKey[E qrdbsdk.Entity](d qrdbsdk.GenericDAO[E], entity E) (string, error) {
	kv, err := entityKV(d, entity)
	return kv.Key, err
}

// expectStored guards a write on the record judged: the batch applies only
// while the record is stored exactly as read. The guard is the bytes read
// back from the storage, not a re-encoding of the record: a record another
// encoder wrote (a newer node with more fields, another field order) is
// matched as stored.
func expectStored[E qrdbsdk.Entity](ctx context.Context, s *DAOStore, d qrdbsdk.GenericDAO[E], judged E) (qrdbsdk.KVGuard, error) {
	kv, err := entityKV(d, judged)
	if err != nil {
		return qrdbsdk.KVGuard{}, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: err}
	}
	if s.batch == nil {
		return qrdbsdk.KVGuard{}, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: errGuardNotHeld}
	}
	stored, err := s.batch.Get(ctx, kv.Key)
	if err != nil {
		return qrdbsdk.KVGuard{}, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust-root record: %w", err)}
	}
	// The record read again after its bytes shows the bytes are still the
	// record judged. A record that changed in between is guarded on the
	// re-encoding of the record judged instead: only bytes that decode to
	// that record match it, so the write is refused and judged again.
	current, err := d.Get(ctx, judged.EntityID())
	if err != nil || stored == nil || !reflect.DeepEqual(current, judged) {
		return qrdbsdk.KVGuard{Key: kv.Key, Value: kv.Value}, nil
	}
	return qrdbsdk.KVGuard{Key: kv.Key, Value: stored}, nil
}

// expectAbsent guards the write of a new record: the batch applies only
// while no record is stored under its key.
func expectAbsent[E qrdbsdk.Entity](d qrdbsdk.GenericDAO[E], entity E) (qrdbsdk.KVGuard, error) {
	key, err := entityKey(d, entity)
	if err != nil {
		return qrdbsdk.KVGuard{}, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: err}
	}
	return qrdbsdk.KVGuard{Key: key}, nil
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
	return context.WithValue(ctx, fenceKey{}, qrdbsdk.KVGuard{Key: s.guardKey, Value: value}), nil
}

// saveGuarded saves entities through d in one batch that commits only
// while the write guard ctx holds is still the holder's and every judged
// guard holds; a batch of root records advances the store revision in the
// same batch, so a reader that saw the revision unchanged across a read saw
// no root record change within it (platformWithdrawals). applied=false with a nil error reports that a
// judged record changed since it was read: nothing was written, and the
// caller reads again. A batch the write guard refused returns
// ErrStoreConflict: nothing is written once another writer has taken the
// guard over.
func saveGuarded[E qrdbsdk.Entity](ctx context.Context, s *DAOStore, d qrdbsdk.GenericDAO[E], judged []qrdbsdk.KVGuard, entities ...E) (bool, error) {
	fence, ok := ctx.Value(fenceKey{}).(qrdbsdk.KVGuard)
	if !ok || s.batch == nil {
		return false, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: errGuardNotHeld}
	}
	if len(entities) == 0 {
		return true, nil
	}
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return false, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: fmt.Errorf("trust-root store revision: %w", err)}
	}
	uow := qrdbsdk.NewDAOUnitOfWork(&fencedStore{MultiGuardedBatchKVStore: s.batch, fence: fence, judged: judged})
	for _, entity := range entities {
		if err := qrdbsdk.RegisterDAOSave(uow, d, entity); err != nil {
			uow.Rollback()
			return false, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: err}
		}
	}
	// A batch of root records advances the revision; a list's change is
	// read from the list itself (platformWithdrawals).
	if _, records := any(entities[0]).(*TrustCertEntity); records {
		revision := &writeGuardEntity{ID: s.revisionID, Name: revisionName, Holder: hex.EncodeToString(nonce[:])}
		if err := qrdbsdk.RegisterDAOSave(uow, s.guard, revision); err != nil {
			uow.Rollback()
			return false, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: err}
		}
	}
	err := uow.Commit(ctx)
	switch {
	case err == nil:
		return true, nil
	case !errors.Is(err, qrdbsdk.ErrKVNotApplied):
		return false, &SentinelCauseError{Sentinel: ErrStorageWrite, Cause: err}
	}
	// Refused: by the write guard, or by a judged record.
	held, err := s.batch.Get(ctx, fence.Key)
	if err != nil {
		return false, &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust-root write guard: %w", err)}
	}
	if !bytes.Equal(held, fence.Value) {
		return false, ErrStoreConflict
	}
	return false, nil
}

// revisionName names the store revision record: every guarded batch of
// root records rewrites it (saveGuarded).
const revisionName = "trust-root-revision"

// storeRevision returns the store revision: it changes with every guarded
// write of root records. A store no guarded write has reached has the empty revision.
func (s *DAOStore) storeRevision(ctx context.Context) (string, error) {
	revision, err := s.guard.Get(ctx, s.revisionID)
	switch {
	case qrdbsdk.IsDAONotFound(err):
		return "", nil
	case err != nil:
		return "", &SentinelCauseError{Sentinel: ErrStorageRead, Cause: fmt.Errorf("trust-root store revision: %w", err)}
	}
	return revision.Holder, nil
}
