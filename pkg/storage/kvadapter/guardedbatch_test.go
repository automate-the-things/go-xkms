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
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
)

// A backend that can run a guarded batch is exposed as go-qrdb's
// MultiGuardedBatchKVStore, and the probe the SDK runs reads it as capable.
func TestNew_GuardedBatchBackendSatisfiesMultiGuardedBatchKVStore(t *testing.T) {
	ctx := context.Background()
	b := storage.NewMemory()
	t.Cleanup(func() { _ = b.Close() })
	kv, err := New(b)
	require.NoError(t, err)

	mg, ok := kv.(qrdbsdk.MultiGuardedBatchKVStore)
	require.True(t, ok, "%T must expose MultiGuardedBatchKVStore", kv)
	// The SDK's capability probe: an absent-guard batch with no writes is a
	// no-op, and a capable store answers it without an error.
	_, err = mg.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: "probe"}}, nil)
	require.NoError(t, err)

	applied, err := mg.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "e"}},
		[]qrdbsdk.KVWrite{{Key: "e", Value: []byte("1")}, {Key: "i", Value: []byte("e")}})
	require.NoError(t, err)
	require.True(t, applied)

	// The single-guard form: guard holds -> applied; stale -> nothing written.
	applied, err = mg.PutAllIfUnchanged(ctx, "e", []byte("1"),
		[]qrdbsdk.KVWrite{{Key: "e", Value: []byte("2")}, {Key: "i", Delete: true}})
	require.NoError(t, err)
	require.True(t, applied)
	applied, err = mg.PutAllIfUnchanged(ctx, "e", []byte("1"),
		[]qrdbsdk.KVWrite{{Key: "e", Value: []byte("3")}})
	require.NoError(t, err)
	require.False(t, applied)
	got, err := b.Get(ctx, "e")
	require.NoError(t, err)
	require.Equal(t, []byte("2"), got)
	exists, err := b.Exists(ctx, "i")
	require.NoError(t, err)
	require.False(t, exists)
}

// newGuardedBatchStore wraps a memory backend, which implements
// storage.GuardedBatcher, and asserts the multi-key guarded batch that
// go-qrdb's dao unit of work requires.
func newGuardedBatchStore(t *testing.T) qrdbsdk.MultiGuardedBatchKVStore {
	t.Helper()
	backend := storage.NewMemory()
	t.Cleanup(func() { _ = backend.Close() })

	store, err := New(backend)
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

// guardedNoBatchBackend has the guarded single-key verbs but no batch.
type guardedNoBatchBackend struct {
	storage.Backend
	storage.CompareAndSwapper
	storage.CompareAndDeleter
}

func TestNew_BackendWithoutGuardedBatchDoesNotClaimIt(t *testing.T) {
	b := storage.NewMemory()
	t.Cleanup(func() { _ = b.Close() })
	kv, err := New(guardedNoBatchBackend{
		Backend:           b,
		CompareAndSwapper: b.(storage.CompareAndSwapper),
		CompareAndDeleter: b.(storage.CompareAndDeleter),
	})
	require.NoError(t, err)
	_, ok := kv.(qrdbsdk.AtomicKVStore)
	require.True(t, ok, "the single-key capability is unaffected")
	_, ok = kv.(qrdbsdk.MultiGuardedBatchKVStore)
	require.False(t, ok, "%T must not claim a guarded batch its backend lacks", kv)
}

// unsupportedBatchBackend claims the batch by type but refuses at run time,
// as a QRDB backend over a client without a transaction service does.
type unsupportedBatchBackend struct{ storage.Backend }

func (unsupportedBatchBackend) PutAllIfAllUnchanged(context.Context, []qrdbsdk.KVGuard, []qrdbsdk.KVWrite) (bool, error) {
	return false, storage.ErrGuardedBatchUnsupported
}

func (u unsupportedBatchBackend) CompareAndSwap(ctx context.Context, k string, e, n []byte) (bool, []byte, error) {
	return u.Backend.(storage.CompareAndSwapper).CompareAndSwap(ctx, k, e, n)
}

func (u unsupportedBatchBackend) CompareAndDelete(ctx context.Context, k string, e []byte) (bool, error) {
	return u.Backend.(storage.CompareAndDeleter).CompareAndDelete(ctx, k, e)
}

// A run-time refusal reaches the SDK as storage.GuardedBatchUnsupportedError,
// which matches qrdbsdk.ErrKVAtomicWriteUnsupported, so the SDK's probe reads
// "this store cannot" and fails closed.
func TestGuardedBatchAdapter_RunTimeRefusalIsGuardedBatchUnsupported(t *testing.T) {
	b := storage.NewMemory()
	t.Cleanup(func() { _ = b.Close() })
	kv, err := New(unsupportedBatchBackend{b})
	require.NoError(t, err)
	mg, ok := kv.(qrdbsdk.MultiGuardedBatchKVStore)
	require.True(t, ok)

	_, err = mg.PutAllIfAllUnchanged(context.Background(), nil, []qrdbsdk.KVWrite{{Key: "k", Value: []byte("v")}})
	require.True(t, errors.Is(err, qrdbsdk.ErrKVAtomicWriteUnsupported), "err = %v", err)
	require.True(t, errors.Is(err, qrdbsdk.ErrKVNotApplied), "a refused capability wrote nothing: err = %v", err)
	var unsupported *storage.GuardedBatchUnsupportedError
	require.True(t, errors.As(err, &unsupported), "err = %v", err)
	require.True(t, errors.Is(err, storage.ErrGuardedBatchUnsupported), "the backend's refusal is kept: err = %v", err)

	// The probe's no-op batch is refused the same way.
	_, err = mg.PutAllIfAllUnchanged(context.Background(), []qrdbsdk.KVGuard{{Key: "probe"}}, nil)
	require.True(t, errors.Is(err, qrdbsdk.ErrKVAtomicWriteUnsupported), "err = %v", err)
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
