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

package xkms

import (
	"context"
	"sync/atomic"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// afterSwapKV runs hook once, right after a compare-and-swap that succeeded.
type afterSwapKV struct {
	*qrdbsdk.MemoryKVStore
	armed atomic.Bool
	hook  func()
}

func (s *afterSwapKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	swapped, err := s.MemoryKVStore.CompareAndSwap(ctx, key, expected, next)
	if err == nil && swapped && s.armed.CompareAndSwap(true, false) {
		s.hook()
	}
	return swapped, err
}

// A metadata update that leaves the policy record empty must not erase a
// revocation another instance saved after the update's swap.
func TestKeyMetadataUpdate_EmptyRecordKeepsAConcurrentRevocation(t *testing.T) {
	ctx := context.Background()
	shared := qrdbsdk.NewMemoryKVStore()
	kv := &afterSwapKV{MemoryKVStore: shared}
	storeA, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	storeB, err := keypolicy.NewStore(dao.NewStoreFactory(shared))
	require.NoError(t, err)

	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(storeA)
	storeSymmetricKey(t, svc, "kdf-base")
	_, err = svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{
		Backend: "software", KeyID: "kdf-base", Tags: map[string]string{"team": "a"},
	})
	require.NoError(t, err)

	kv.hook = func() {
		rec, found, err := storeB.Load(ctx, "", "software", "kdf-base")
		require.NoError(t, err)
		require.True(t, found)
		rec.Status = keypolicy.StatusRevoked
		rec.RevokeReason = "compromised"
		require.NoError(t, storeB.Put(ctx, "", rec))
	}
	kv.armed.Store(true)

	_, err = svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{
		Backend: "software", KeyID: "kdf-base", RemoveTags: []string{"team"},
	})
	require.NoError(t, err)
	require.False(t, kv.armed.Load(), "the interleaved revocation never ran")

	rec, found, err := storeB.Load(ctx, "", "software", "kdf-base")
	require.NoError(t, err)
	require.True(t, found, "the revoked record was deleted")
	assert.Equal(t, keypolicy.StatusRevoked, rec.Status)
	assert.Equal(t, "compromised", rec.RevokeReason)
}
