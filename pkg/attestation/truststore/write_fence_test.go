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
	"encoding/json"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A holder whose lease passed and whose guard another writer took over
// commits nothing: its delayed write is refused by the storage, whatever
// its context allows.
func TestLockWrites_DelayedWriteAfterTakeoverCommitsNothing(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	cert := generateTestCert(t, "Delayed CA")
	fp := Fingerprint(cert)
	require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)))
	require.NoError(t, store.Delete(ctx, fp))
	tombstone, err := store.dao.Get(ctx, store.computeID(fp))
	require.NoError(t, err)

	guarded, unlock, err := store.lockWrites(ctx)
	require.NoError(t, err)
	defer unlock()

	// The lease passes and another writer takes the guard over.
	held, err := store.guard.Get(ctx, store.guardIDGen.NextID(&writeGuardEntity{Name: writeGuardName}))
	require.NoError(t, err)
	expired := *held
	expired.Expires = time.Now().Add(-time.Second)
	swapped, err := store.guard.CompareAndSwap(ctx, held, &expired)
	require.NoError(t, err)
	require.True(t, swapped)
	_, release, err := store.lockWrites(ctx)
	require.NoError(t, err)
	defer release()

	// The first holder's delayed restore clears the tombstone only if the
	// storage ignores the guard.
	restored := *tombstone
	restored.Removed = false
	judged, err := expectStored(ctx, store, store.dao, tombstone)
	require.NoError(t, err)
	applied, err := saveGuarded(context.WithoutCancel(guarded), store, store.dao, []qrdbsdk.KVGuard{judged}, &restored)
	require.ErrorIs(t, err, ErrStoreConflict)
	require.False(t, applied)

	record, err := store.dao.Get(ctx, store.computeID(fp))
	require.NoError(t, err)
	require.True(t, isTombstone(record), "a holder past its lease cleared a tombstone")
}

// A record whose stored bytes are not the re-encoding of the record they
// decode to (a field a newer node writes) is still changed and removed:
// the write is guarded on the bytes as stored.
func TestExpectStored_GuardsOnTheStoredBytesNotTheReencoding(t *testing.T) {
	store := newTestDAOTrustStore(t)
	ctx := context.Background()
	cert := generateTestCert(t, "Newer Encoder CA")
	fp := Fingerprint(cert)
	require.NoError(t, store.Add(ctx, cert, purposeOpts(PurposeIDevIDIssuer)))

	extend := func() {
		t.Helper()
		entity, err := store.dao.Get(ctx, store.computeID(fp))
		require.NoError(t, err)
		key, err := entityKey(store.dao, entity)
		require.NoError(t, err)
		raw, err := store.batch.Get(ctx, key)
		require.NoError(t, err)
		// Numbers are kept as written: a record ID is a uint64.
		decoder := json.NewDecoder(bytes.NewReader(raw))
		decoder.UseNumber()
		var fields map[string]any
		require.NoError(t, decoder.Decode(&fields), "the record is stored as JSON")
		fields["fieldOfANewerNode"] = "kept"
		extended, err := json.Marshal(fields)
		require.NoError(t, err)
		require.NoError(t, store.batch.Put(ctx, key, extended))
		reencoded, err := entityKV(store.dao, entity)
		require.NoError(t, err)
		require.NotEqual(t, reencoded.Value, extended, "the stored bytes must differ from the re-encoding")
	}

	// stored reads the record's fields as stored.
	stored := func() map[string]any {
		t.Helper()
		entity, err := store.dao.Get(ctx, store.computeID(fp))
		require.NoError(t, err)
		key, err := entityKey(store.dao, entity)
		require.NoError(t, err)
		raw, err := store.batch.Get(ctx, key)
		require.NoError(t, err)
		var fields map[string]any
		require.NoError(t, json.Unmarshal(raw, &fields))
		return fields
	}

	extend()
	meta, err := store.SetPurpose(ctx, fp, PurposeUserCA)
	require.NoError(t, err)
	require.Equal(t, PurposeUserCA, meta.Purpose)
	// Finding 6: the reclassification keeps the newer node's field.
	fields := stored()
	assert.Equal(t, "kept", fields["fieldOfANewerNode"], "the reclassification dropped a field a newer node wrote")
	record, err := store.dao.Get(ctx, store.computeID(fp))
	require.NoError(t, err)
	assert.Equal(t, string(PurposeUserCA), record.Purpose)

	extend()
	require.NoError(t, store.Delete(ctx, fp))
	record, err = store.dao.Get(ctx, store.computeID(fp))
	require.NoError(t, err)
	require.True(t, isTombstone(record))
	assert.Equal(t, "kept", stored()["fieldOfANewerNode"], "the removal dropped a field a newer node wrote")
}
