// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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

//go:build tpm_simulator

package tpm2

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/tpm2/store"
	"github.com/jeremyhahn/go-xkms/pkg/types"
)

var errRemovalFailed = errors.New("removal failed")

// interruptedKV fails every removal after the first left ones; a negative
// left fails none.
type interruptedKV struct {
	qrdbsdk.AtomicKVStore
	left int
}

func (kv *interruptedKV) Delete(ctx context.Context, key string) error {
	if kv.left == 0 {
		return errRemovalFailed
	}
	kv.left--
	return kv.AtomicKVStore.Delete(ctx, key)
}

func (kv *interruptedKV) CompareAndDelete(ctx context.Context, key string, expected []byte) (bool, error) {
	if kv.left == 0 {
		return false, errRemovalFailed
	}
	kv.left--
	return kv.AtomicKVStore.CompareAndDelete(ctx, key, expected)
}

// A deletion that fails between the private and the public blob leaves a key
// the TPM can load no more: the next one removes the rest.
func TestBackend_DeleteKey_FinishesHalfRemovedKey(t *testing.T) {
	ctx := context.Background()
	kv := &interruptedKV{AtomicKVStore: qrdbsdk.NewMemoryKVStore(), left: -1}
	keys, err := store.NewBlobStore(slog.New(slog.NewTextHandler(io.Discard, nil)), dao.NewStoreFactory(kv))
	require.NoError(t, err)
	b, err := NewBackend(&Config{UseSimulator: true, Keys: keys, CN: "delete-retry-test"})
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, b.Close()) })

	attrs := func() *types.KeyAttributes { return ecKey("", "half-removed", "") }
	_, err = b.GenerateKey(ctx, attrs())
	require.NoError(t, err)

	kv.left = 1
	require.ErrorIs(t, b.DeleteKey(ctx, attrs()), errRemovalFailed)
	_, err = keys.Get(attrs(), store.FSEXT_PRIVATE_BLOB)
	require.ErrorIs(t, err, store.ErrBlobNotFound)
	_, err = keys.Get(attrs(), store.FSEXT_PUBLIC_BLOB)
	require.NoError(t, err, "the second step failed")
	require.ErrorIs(t, b.DeleteKey(ctx, attrs()), errRemovalFailed, "the store still fails")

	kv.left = -1
	require.NoError(t, b.DeleteKey(ctx, attrs()))
	for _, ext := range []types.FSExtension{store.FSEXT_PRIVATE_BLOB, store.FSEXT_PUBLIC_BLOB} {
		_, err = keys.Get(attrs(), ext)
		assert.ErrorIs(t, err, store.ErrBlobNotFound)
	}
	require.ErrorIs(t, b.DeleteKey(ctx, attrs()), store.ErrBlobNotFound, "nothing is left to finish")
}
