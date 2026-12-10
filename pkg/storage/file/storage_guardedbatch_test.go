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

package file

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/storagetest"
	"github.com/stretchr/testify/require"
)

func TestFileStorage_GuardedBatchContract(t *testing.T) {
	storagetest.RunGuardedBatchContract(t, storagetest.Config{
		NewBackend: func(t *testing.T) storage.Backend {
			fs, err := New(t.TempDir())
			if err != nil {
				t.Fatalf("New: %v", err)
			}
			t.Cleanup(func() { _ = fs.Close() })
			return fs
		},
		Key: "keys/contract-subject",
	})
}

// Every guard and write key is validated before anything is evaluated, so a
// traversal key anywhere in the batch is an error and nothing is written.
func TestFileStorage_GuardedBatch_InvalidKey(t *testing.T) {
	ctx := context.Background()
	fs, err := New(t.TempDir())
	require.NoError(t, err)
	t.Cleanup(func() { _ = fs.Close() })

	gb, ok := fs.(storage.GuardedBatcher)
	require.True(t, ok, "file storage claims the guarded-batch capability")

	applied, err := gb.PutAllIfAllUnchanged(ctx, nil,
		[]qrdbsdk.KVWrite{{Key: "keys/ok", Value: []byte("x")}, {Key: "../escape", Value: []byte("x")}})
	require.Error(t, err)
	require.False(t, applied)
	exists, err := fs.Exists(ctx, "keys/ok")
	require.NoError(t, err)
	require.False(t, exists, "a rejected batch writes nothing")

	applied, err = gb.PutAllIfAllUnchanged(ctx, []qrdbsdk.KVGuard{{Key: "../escape"}}, nil)
	require.Error(t, err)
	require.False(t, applied)
}
