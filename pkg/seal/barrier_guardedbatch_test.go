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
	"bytes"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/storagetest"
)

func newUnsealedBarrierOver(t *testing.T, base storage.Backend) *Barrier {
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

// The BarrierBackend is held to the same guarded-batch contract as the plain
// backends: guards compare plaintext, writes land whole or not at all.
func TestBarrierBackend_GuardedBatchContract(t *testing.T) {
	storagetest.RunGuardedBatchContract(t, storagetest.Config{
		NewBackend: func(t *testing.T) storage.Backend {
			base := storage.NewMemory()
			t.Cleanup(func() { _ = base.Close() })
			return NewBarrierBackend(newUnsealedBarrierOver(t, base))
		},
	})
}

// A batch through the Barrier stores ciphertext in the base, and a guard on
// the PLAINTEXT holds even though the base holds an envelope.
func TestBarrier_PutAllIfAllUnchanged_EncryptsWritesAndGuardsPlaintext(t *testing.T) {
	ctx := t.Context()
	base := storage.NewMemory()
	t.Cleanup(func() { _ = base.Close() })
	barrier := newUnsealedBarrierOver(t, base)

	applied, err := barrier.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "creds/a"}},
		[]qrdbsdk.KVWrite{{Key: "creds/a", Value: []byte("plain-a")}, {Key: "creds/idx", Value: []byte("ref")}})
	require.NoError(t, err)
	require.True(t, applied)

	stored, err := base.Get(ctx, "creds/a")
	require.NoError(t, err)
	require.False(t, bytes.Contains(stored, []byte("plain-a")), "the base must hold ciphertext")

	applied, err = barrier.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "creds/a", Value: []byte("plain-a")}},
		[]qrdbsdk.KVWrite{{Key: "creds/a", Value: []byte("plain-b")}, {Key: "creds/idx", Delete: true}})
	require.NoError(t, err)
	require.True(t, applied, "a plaintext guard must hold over the stored envelope")

	got, err := barrier.Get(ctx, "creds/a")
	require.NoError(t, err)
	require.Equal(t, []byte("plain-b"), got)
	exists, err := base.Exists(ctx, "creds/idx")
	require.NoError(t, err)
	require.False(t, exists)

	applied, err = barrier.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "creds/a", Value: []byte("plain-a")}},
		[]qrdbsdk.KVWrite{{Key: "creds/a", Value: []byte("plain-c")}})
	require.NoError(t, err)
	require.False(t, applied, "a stale plaintext guard must refuse")
	got, err = barrier.Get(ctx, "creds/a")
	require.NoError(t, err)
	require.Equal(t, []byte("plain-b"), got)
}

// plainOnlyBackend exposes only storage.Backend, hiding every optional
// capability of the backend it wraps.
type plainOnlyBackend struct{ storage.Backend }

// A base that cannot run a guarded batch is refused with
// storage.GuardedBatchUnsupportedError, which matches the SDK's
// ErrKVAtomicWriteUnsupported (what the SDK's probe reads as "this store
// cannot"), never approximated with a loop of writes.
func TestBarrier_PutAllIfAllUnchanged_BaseWithoutCapabilityRefuses(t *testing.T) {
	ctx := t.Context()
	mem := storage.NewMemory()
	t.Cleanup(func() { _ = mem.Close() })
	barrier := newUnsealedBarrierOver(t, plainOnlyBackend{mem})

	applied, err := barrier.PutAllIfAllUnchanged(ctx, nil,
		[]qrdbsdk.KVWrite{{Key: "creds/a", Value: []byte("v")}})
	require.False(t, applied)
	require.True(t, errors.Is(err, qrdbsdk.ErrKVAtomicWriteUnsupported), "err = %v", err)
	var unsupported *storage.GuardedBatchUnsupportedError
	require.True(t, errors.As(err, &unsupported), "err = %v, want *storage.GuardedBatchUnsupportedError", err)
	exists, err := mem.Exists(ctx, "creds/a")
	require.NoError(t, err)
	require.False(t, exists)
}
