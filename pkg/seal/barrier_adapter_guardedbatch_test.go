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
	"context"
	"io"
	"log/slog"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// guardedBatcher is the capability go-qrdb's StorageBarrier asserts on the
// storage it wraps before a guarded multi-key batch.
type guardedBatcher interface {
	PutAllIfAllUnchanged(ctx context.Context, guards []qrdbsdk.KVGuard, writes []qrdbsdk.KVWrite) (bool, error)
}

func TestGuardStorage_ForwardsGuardedBatchOnlyWhenTheBaseHasOne(t *testing.T) {
	_, ok := guardStorage(storage.NewMemory()).(guardedBatcher)
	assert.True(t, ok, "the memory backend applies guarded batches, so the wrapper must offer one")
}

func TestBarrier_GuardedBatchOverMemoryBackend(t *testing.T) {
	ctx := context.Background()
	barrier, err := NewBarrier(slog.New(slog.NewTextHandler(io.Discard, nil)), storage.NewMemory(),
		BarrierConfig{RootKeyPath: "test-root-key"}, NewSoftwareStrategy())
	require.NoError(t, err)
	creds, err := CredentialsFor(t.Context(), []byte("test-password"))
	require.NoError(t, err)
	defer creds.Secret.Destroy()
	require.NoError(t, barrier.Initialize(ctx, creds))

	applied, err := barrier.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "a"}, {Key: "b"}},
		[]qrdbsdk.KVWrite{{Key: "a", Value: []byte("1")}, {Key: "b", Value: []byte("2")}})
	require.NoError(t, err)
	assert.True(t, applied)

	applied, err = barrier.PutAllIfAllUnchanged(ctx,
		[]qrdbsdk.KVGuard{{Key: "a", Value: []byte("stale")}},
		[]qrdbsdk.KVWrite{{Key: "b", Value: []byte("3")}})
	require.NoError(t, err)
	assert.False(t, applied, "a guard on a changed plaintext refuses the batch")
}
