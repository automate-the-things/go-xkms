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

package kvadapter_test

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
)

// newGuardedBatchStore wraps a memory backend, which implements
// storage.GuardedBatcher, and asserts the multi-key guarded batch that
// go-qrdb's dao unit of work requires.
func newGuardedBatchStore(t *testing.T) qrdbsdk.MultiGuardedBatchKVStore {
	t.Helper()
	backend := storage.NewMemory()
	t.Cleanup(func() { _ = backend.Close() })

	store, err := kvadapter.New(backend)
	require.NoError(t, err)
	mg, ok := store.(qrdbsdk.MultiGuardedBatchKVStore)
	require.True(t, ok, "adapter over a GuardedBatcher backend must offer the multi-key guarded batch")
	return mg
}

func TestAtomicAdapter_PutAllIfAllUnchanged_AppliesWhileGuardsHold(t *testing.T) {
	ctx := context.Background()
	store := newGuardedBatchStore(t)

	applied, err := store.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "a"}, {Key: "b"}},
		[]qrdbsdk.KVWrite{{Key: "a", Value: []byte("1")}, {Key: "b", Value: []byte("2")}})
	require.NoError(t, err)
	require.True(t, applied)

	got, err := store.Get(ctx, "b")
	require.NoError(t, err)
	require.Equal(t, []byte("2"), got)

	// The absent-guard on "a" no longer holds: nothing is written.
	applied, err = store.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "a"}},
		[]qrdbsdk.KVWrite{{Key: "c", Value: []byte("3")}})
	require.NoError(t, err)
	require.False(t, applied)
	exists, err := store.Exists(ctx, "c")
	require.NoError(t, err)
	require.False(t, exists)
}

func TestAtomicAdapter_PutAllIfUnchanged_SingleGuard(t *testing.T) {
	ctx := context.Background()
	store := newGuardedBatchStore(t)
	require.NoError(t, store.Put(ctx, "owner", []byte("me")))

	applied, err := store.PutAllIfUnchanged(ctx, "owner", []byte("me"),
		[]qrdbsdk.KVWrite{{Key: "x", Value: []byte("1")}})
	require.NoError(t, err)
	require.True(t, applied)

	applied, err = store.PutAllIfUnchanged(ctx, "owner", []byte("you"),
		[]qrdbsdk.KVWrite{{Key: "y", Value: []byte("1")}})
	require.NoError(t, err)
	require.False(t, applied)
}
