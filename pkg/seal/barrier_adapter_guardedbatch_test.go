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
	"reflect"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noBatchBackend hides its base's guarded batch (and every other optional
// capability), standing in for a backend that cannot do a guarded batch.
type noBatchBackend struct{ storage.Backend }

// go-qrdb's barrier writes through PutAllIfAllUnchanged and falls back to its
// own path only when the refusal is one its kvstore recognises as "this store
// cannot". A backend without the capability must either persist the batch or
// answer with that recognised refusal; any other error loses the write.
func TestGuardedStorageBackend_BatchUnsupportedIsRecognisedByQRDB(t *testing.T) {
	ctx := context.Background()
	base := noBatchBackend{storage.NewMemory()}
	t.Cleanup(func() { _ = base.Close() })
	require.NotImplements(t, (*storage.GuardedBatcher)(nil), base,
		"the fixture must not claim the capability, or this test proves nothing")

	g := guardedStorageBackend{base}
	const key = "creds/batch"
	ok, err := g.PutAllIfAllUnchanged(ctx, nil, []qrdbsdk.KVWrite{{Key: key, Value: []byte("v")}})
	if err == nil {
		require.True(t, ok)
		got, getErr := base.Get(ctx, key)
		require.NoError(t, getErr)
		assert.Equal(t, []byte("v"), got)
		return
	}
	assert.True(t, chainHasQRDBGuardedBatchUnsupported(err),
		"go-qrdb treats only kvstore.GuardedBatchUnsupportedError as unsupported, got %v", err)
	assert.ErrorIs(t, err, storage.ErrGuardedBatchUnsupported,
		"xkms callers still see their own sentinel")
	assert.False(t, ok)
}

// qrdbKVStorePkgPath is the package of go-qrdb's typed guarded-batch error.
// Tests reach go-qrdb only through sdk/go (docs/18 V40), and sdk/go does not
// re-export GuardedBatchUnsupportedError, so the chain is matched by type
// identity instead of errors.As.
const qrdbKVStorePkgPath = "github.com/jeremyhahn/go-qrdb/pkg/kvstore"

// chainHasQRDBGuardedBatchUnsupported reports whether err's chain carries a
// *kvstore.GuardedBatchUnsupportedError from go-qrdb.
func chainHasQRDBGuardedBatchUnsupported(err error) bool {
	pending := []error{err}
	for len(pending) > 0 {
		e := pending[0]
		pending = pending[1:]
		if e == nil {
			continue
		}
		if typ := reflect.TypeOf(e); typ.Kind() == reflect.Pointer &&
			typ.Elem().PkgPath() == qrdbKVStorePkgPath &&
			typ.Elem().Name() == "GuardedBatchUnsupportedError" {
			return true
		}
		switch u := e.(type) {
		case interface{ Unwrap() error }:
			pending = append(pending, u.Unwrap())
		case interface{ Unwrap() []error }:
			pending = append(pending, u.Unwrap()...)
		}
	}
	return false
}
