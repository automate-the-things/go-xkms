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

package seal

import (
	"testing"

	"github.com/jeremyhahn/go-qrdb/pkg/kvstore"
	qrdbseal "github.com/jeremyhahn/go-qrdb/pkg/seal"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

func newGuardedBatchBarrier(t *testing.T, base storage.Backend) *Barrier {
	t.Helper()
	barrier, err := NewBarrier(testLogger(), base, BarrierConfig{
		RootKeyPath: "test/root-key",
	}, NewSoftwareStrategy())
	require.NoError(t, err)
	creds, err := CredentialsFor(t.Context(), []byte("test-password"))
	require.NoError(t, err)
	defer creds.Secret.Destroy()
	initAndUnsealBarrier(t, barrier, creds)
	return barrier
}

func TestBarrier_PutAllIfAllUnchanged_AppliesEveryWrite(t *testing.T) {
	ctx := t.Context()
	barrier := newGuardedBatchBarrier(t, storage.NewMemory())
	require.NoError(t, barrier.Put(ctx, "batch/entry", []byte("v1")))
	require.NoError(t, barrier.Put(ctx, "batch/old", []byte("gone")))

	applied, err := barrier.PutAllIfAllUnchanged(ctx,
		[]kvstore.Guard{{Key: "batch/entry", Value: []byte("v1")}, {Key: "batch/index"}},
		[]kvstore.KV{
			{Key: "batch/entry", Value: []byte("v2")},
			{Key: "batch/index", Value: []byte("ref")},
			{Key: "batch/old", Delete: true},
		})
	require.NoError(t, err)
	assert.True(t, applied)

	got, err := barrier.Get(ctx, "batch/entry")
	require.NoError(t, err)
	assert.Equal(t, []byte("v2"), got)
	got, err = barrier.Get(ctx, "batch/index")
	require.NoError(t, err)
	assert.Equal(t, []byte("ref"), got)
	_, err = barrier.Get(ctx, "batch/old")
	assert.Error(t, err)
}

func TestBarrier_PutAllIfAllUnchanged_StaleGuardWritesNothing(t *testing.T) {
	ctx := t.Context()
	barrier := newGuardedBatchBarrier(t, storage.NewMemory())
	require.NoError(t, barrier.Put(ctx, "batch/entry", []byte("v1")))

	applied, err := barrier.PutAllIfAllUnchanged(ctx,
		[]kvstore.Guard{{Key: "batch/entry", Value: []byte("stale")}},
		[]kvstore.KV{
			{Key: "batch/entry", Value: []byte("v2")},
			{Key: "batch/index", Value: []byte("ref")},
		})
	require.NoError(t, err)
	assert.False(t, applied)

	got, err := barrier.Get(ctx, "batch/entry")
	require.NoError(t, err)
	assert.Equal(t, []byte("v1"), got)
	_, err = barrier.Get(ctx, "batch/index")
	assert.Error(t, err)
}

func TestBarrier_PutAllIfAllUnchanged_AbsentGuardOnPresentKeyRefuses(t *testing.T) {
	ctx := t.Context()
	barrier := newGuardedBatchBarrier(t, storage.NewMemory())
	require.NoError(t, barrier.Put(ctx, "batch/entry", []byte("v1")))

	applied, err := barrier.PutAllIfAllUnchanged(ctx,
		[]kvstore.Guard{{Key: "batch/entry"}},
		[]kvstore.KV{{Key: "batch/entry", Value: []byte("v2")}})
	require.NoError(t, err)
	assert.False(t, applied)

	got, err := barrier.Get(ctx, "batch/entry")
	require.NoError(t, err)
	assert.Equal(t, []byte("v1"), got)
}

func TestBarrier_PutAllIfAllUnchanged_BackendWithoutBatchFailsClosed(t *testing.T) {
	ctx := t.Context()
	barrier := newGuardedBatchBarrier(t, newMemoryBackend())

	applied, err := barrier.PutAllIfAllUnchanged(ctx,
		[]kvstore.Guard{{Key: "batch/entry"}},
		[]kvstore.KV{{Key: "batch/entry", Value: []byte("v1")}})
	require.Error(t, err)
	assert.False(t, applied)
	var unsupported *kvstore.GuardedBatchUnsupportedError
	require.ErrorAs(t, err, &unsupported)
	assert.ErrorIs(t, err, qrdbseal.ErrGuardedBatchUnsupported)

	_, err = barrier.Get(ctx, "batch/entry")
	assert.Error(t, err)
}
