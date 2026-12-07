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

	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// A backend with a guarded batch yields a store a DAO unit of work accepts,
// and the guards decide the whole batch.
func TestNew_GuardedBatchBackendOffersMultiGuardedBatch(t *testing.T) {
	ctx := context.Background()
	backend := storage.NewMemory()
	t.Cleanup(func() { _ = backend.Close() })

	store, err := New(backend)
	require.NoError(t, err)
	batch, ok := store.(kvstore.MultiGuardedBatchKVStore)
	require.True(t, ok, "a backend with a guarded batch must yield a MultiGuardedBatchKVStore")

	require.NoError(t, store.Put(ctx, "owner", []byte("me")))

	applied, err := batch.PutAllIfUnchanged(ctx, "owner", []byte("other"),
		[]qrdbsdk.KVWrite{{Key: "a", Value: []byte("1")}})
	require.NoError(t, err)
	assert.False(t, applied)
	_, err = store.Get(ctx, "a")
	require.Error(t, err, "a guard that does not hold writes nothing")

	applied, err = batch.PutAllIfUnchanged(ctx, "owner", []byte("me"),
		[]qrdbsdk.KVWrite{{Key: "a", Value: []byte("1")}, {Key: "b", Value: []byte("2")}})
	require.NoError(t, err)
	assert.True(t, applied)

	applied, err = batch.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "owner", Value: []byte("me")}, {Key: "b"}},
		[]qrdbsdk.KVWrite{{Key: "a", Delete: true}})
	require.NoError(t, err)
	assert.False(t, applied, "the absence guard on b does not hold")
	got, err := store.Get(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, []byte("1"), got)
}

// A backend without a guarded batch keeps the single-key adapter, which a
// unit of work refuses rather than degrade.
func TestNew_NoGuardedBatchBackendOffersNoBatch(t *testing.T) {
	prefixed, err := storage.NewPrefixBackend(storage.NewMemory(), "tenant")
	require.NoError(t, err)
	store, err := New(prefixed)
	require.NoError(t, err)
	_, ok := store.(kvstore.GuardedBatchKVStore)
	assert.False(t, ok)
}
