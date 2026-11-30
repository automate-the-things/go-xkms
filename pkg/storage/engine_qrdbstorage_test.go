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

package storage

import (
	"context"
	"testing"

	"github.com/stretchr/testify/require"

	qrdbstorage "github.com/jeremyhahn/go-qrdb/sdk/go/storage"
)

// TestNewEngineBackend_QRDBStorageEngines checks that each engine of the qrdb
// SDK storage subpackage adapts to a Backend that round-trips a value.
func TestNewEngineBackend_QRDBStorageEngines(t *testing.T) {
	engines := map[string]func(t *testing.T) qrdbstorage.Storage{
		"memory": func(t *testing.T) qrdbstorage.Storage { return qrdbstorage.NewMemoryStorage() },
		"file": func(t *testing.T) qrdbstorage.Storage {
			eng, err := qrdbstorage.NewFileStorage(t.TempDir())
			require.NoError(t, err)
			return eng
		},
		"pebble": func(t *testing.T) qrdbstorage.Storage {
			eng, err := qrdbstorage.NewPebbleStorage(qrdbstorage.DefaultPebbleConfig(t.TempDir()))
			require.NoError(t, err)
			return eng
		},
	}
	for name, open := range engines {
		t.Run(name, func(t *testing.T) {
			ctx := context.Background()
			b := NewEngineBackend(open(t))
			t.Cleanup(func() { _ = b.Close() })

			require.NoError(t, b.Put(ctx, "keys/a", []byte("v1")))
			got, err := b.Get(ctx, "keys/a")
			require.NoError(t, err)
			require.Equal(t, []byte("v1"), got)

			stored, err := b.PutIfAbsent(ctx, "keys/a", []byte("v2"))
			require.NoError(t, err)
			require.False(t, stored)

			require.NoError(t, b.Delete(ctx, "keys/a"))
			_, err = b.Get(ctx, "keys/a")
			require.ErrorIs(t, err, ErrNotFound)
		})
	}
}
