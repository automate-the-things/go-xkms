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
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/storage/qrdb"
)

var (
	_ GuardedBatcher = (*PrefixBackend)(nil)
	_ GuardedBatcher = (*qrdb.KVStoreBackend)(nil)
)

func TestMemory_PutAllIfAllUnchanged(t *testing.T) {
	ctx := t.Context()
	base := NewMemory()
	gb, ok := base.(GuardedBatcher)
	require.True(t, ok)
	require.NoError(t, base.Put(ctx, "a", []byte("1")))
	require.NoError(t, base.Put(ctx, "old", []byte("x")))

	applied, err := gb.PutAllIfAllUnchanged(ctx,
		[]BatchGuard{{Key: "a", Value: []byte("1")}, {Key: "b"}},
		[]BatchWrite{{Key: "a", Value: []byte("2")}, {Key: "b", Value: []byte("3")}, {Key: "old", Delete: true}})
	require.NoError(t, err)
	assert.True(t, applied)
	got, err := base.Get(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, []byte("2"), got)
	got, err = base.Get(ctx, "b")
	require.NoError(t, err)
	assert.Equal(t, []byte("3"), got)
	_, err = base.Get(ctx, "old")
	assert.Error(t, err)

	applied, err = gb.PutAllIfAllUnchanged(ctx,
		[]BatchGuard{{Key: "a", Value: []byte("1")}},
		[]BatchWrite{{Key: "a", Value: []byte("9")}, {Key: "c", Value: []byte("9")}})
	require.NoError(t, err)
	assert.False(t, applied)
	got, err = base.Get(ctx, "a")
	require.NoError(t, err)
	assert.Equal(t, []byte("2"), got)
	_, err = base.Get(ctx, "c")
	assert.Error(t, err)

	applied, err = gb.PutAllIfAllUnchanged(ctx,
		[]BatchGuard{{Key: "b"}},
		[]BatchWrite{{Key: "b", Value: []byte("9")}})
	require.NoError(t, err)
	assert.False(t, applied)
}
