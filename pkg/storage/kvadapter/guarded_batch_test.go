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

package kvadapter

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// guardedBatchStore adapts backend and asserts the result offers go-qrdb's
// guarded multi-key batch, the capability DAOUnitOfWork.Commit requires.
func guardedBatchStore(t *testing.T, backend storage.Backend) qrdbsdk.MultiGuardedBatchKVStore {
	t.Helper()
	kv, err := New(backend)
	require.NoError(t, err)
	guarded, ok := kv.(qrdbsdk.MultiGuardedBatchKVStore)
	require.True(t, ok, "an adapter over the memory backend must offer atomic multi-key batches")
	return guarded
}

func TestGuardedBatch_AppliesEveryWriteWhenAllGuardsHold(t *testing.T) {
	ctx := context.Background()
	backend := storage.NewMemory()
	require.NoError(t, backend.Put(ctx, "entry", []byte("v1")))
	require.NoError(t, backend.Put(ctx, "old-index", []byte("ref")))
	store := guardedBatchStore(t, backend)

	applied, err := store.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "entry", Value: []byte("v1")}, {Key: "new-index"}},
		[]qrdbsdk.KVWrite{
			{Key: "entry", Value: []byte("v2")},
			{Key: "new-index", Value: []byte("ref")},
			{Key: "old-index", Delete: true},
		})
	require.NoError(t, err)
	assert.True(t, applied)

	value, err := backend.Get(ctx, "entry")
	require.NoError(t, err)
	assert.Equal(t, []byte("v2"), value)
	value, err = backend.Get(ctx, "new-index")
	require.NoError(t, err)
	assert.Equal(t, []byte("ref"), value)
	exists, err := backend.Exists(ctx, "old-index")
	require.NoError(t, err)
	assert.False(t, exists, "a Delete write removes its key in the same batch")
}

func TestGuardedBatch_OneFailedGuardWritesNothing(t *testing.T) {
	ctx := context.Background()
	backend := storage.NewMemory()
	require.NoError(t, backend.Put(ctx, "entry", []byte("v1")))
	require.NoError(t, backend.Put(ctx, "taken", []byte("other")))
	store := guardedBatchStore(t, backend)

	applied, err := store.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "entry", Value: []byte("v1")}, {Key: "taken"}},
		[]qrdbsdk.KVWrite{{Key: "entry", Value: []byte("v2")}, {Key: "taken", Value: []byte("mine")}})
	require.NoError(t, err)
	assert.False(t, applied, "the absence guard on a present key fails the whole batch")

	value, err := backend.Get(ctx, "entry")
	require.NoError(t, err)
	assert.Equal(t, []byte("v1"), value, "a refused batch leaves every key unchanged")
	value, err = backend.Get(ctx, "taken")
	require.NoError(t, err)
	assert.Equal(t, []byte("other"), value)
}

func TestGuardedBatch_EmptyExpectedValueNeverMatchesAbsentKey(t *testing.T) {
	ctx := context.Background()
	backend := storage.NewMemory()
	store := guardedBatchStore(t, backend)

	applied, err := store.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "absent", Value: []byte{}}},
		[]qrdbsdk.KVWrite{{Key: "absent", Value: []byte("v")}})
	require.NoError(t, err)
	assert.False(t, applied, "a non-nil guard value requires the key to be present")
}

func TestGuardedBatch_SingleGuardForm(t *testing.T) {
	ctx := context.Background()
	backend := storage.NewMemory()
	store := guardedBatchStore(t, backend)

	applied, err := store.PutAllIfUnchanged(ctx, "claim", nil,
		[]qrdbsdk.KVWrite{{Key: "claim", Value: []byte("me")}, {Key: "record", Value: []byte("r")}})
	require.NoError(t, err)
	assert.True(t, applied)

	applied, err = store.PutAllIfUnchanged(ctx, "claim", nil,
		[]qrdbsdk.KVWrite{{Key: "record", Value: []byte("overwrite")}})
	require.NoError(t, err)
	assert.False(t, applied, "the claim is held, so the absence guard fails")

	value, err := backend.Get(ctx, "record")
	require.NoError(t, err)
	assert.Equal(t, []byte("r"), value)
}

func TestGuardedBatch_EmptyKeyIsRefused(t *testing.T) {
	ctx := context.Background()
	store := guardedBatchStore(t, storage.NewMemory())

	_, err := store.PutAllIfAllUnchanged(ctx, nil, []qrdbsdk.KVWrite{{Key: "", Value: []byte("v")}})
	require.Error(t, err)
	_, err = store.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: ""}}, nil)
	require.Error(t, err)
}
