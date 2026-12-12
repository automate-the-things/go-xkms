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
	"maps"
	"sync/atomic"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// beforeWriteKV is a memory store that runs hook once, before the first
// write following arm, so a test can place a write by another store between
// a record's read and the write that follows it.
type beforeWriteKV struct {
	*qrdbsdk.MemoryKVStore
	armed atomic.Bool
	hook  func()
}

func (s *beforeWriteKV) fire() {
	if s.armed.CompareAndSwap(true, false) {
		s.hook()
	}
}

func (s *beforeWriteKV) Put(ctx context.Context, key string, value []byte) error {
	s.fire()
	return s.MemoryKVStore.Put(ctx, key, value)
}

func (s *beforeWriteKV) CompareAndSwap(ctx context.Context, key string, expected, next []byte) (bool, error) {
	s.fire()
	return s.MemoryKVStore.CompareAndSwap(ctx, key, expected, next)
}

// TestKeyUse_DoesNotOverwriteAConcurrentRevocation proves a use counted from
// a policy record read before another store revoked the key does not write
// the stale record back over the revocation: the use is refused as revoked
// and the stored record stays revoked. The two stores share one datastore
// but not a process lock, as two service instances do.
func TestKeyUse_DoesNotOverwriteAConcurrentRevocation(t *testing.T) {
	ctx := context.Background()
	shared := qrdbsdk.NewMemoryKVStore()
	kv := &beforeWriteKV{MemoryKVStore: shared}
	storeA, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	storeB, err := keypolicy.NewStore(dao.NewStoreFactory(shared))
	require.NoError(t, err)

	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(storeA)
	storeSymmetricKey(t, svc, "kdf-base")
	call := func() error {
		_, err := svc.DeriveKey(ctx, &transport.DeriveKeyRequest{
			Backend: "software", KeyID: "kdf-base", Algorithm: "hkdf", Hash: "SHA-256", KeyLength: 32, Info: []byte("ctx"),
		})
		return err
	}
	require.NoError(t, call())

	kv.hook = func() {
		rec, found, err := storeB.Load(ctx, "", "software", "kdf-base")
		require.NoError(t, err)
		require.True(t, found)
		rec.Status = keypolicy.StatusRevoked
		rec.RevokeReason = "compromised"
		require.NoError(t, storeB.Put(ctx, "", rec))
	}
	kv.armed.Store(true)

	var unavailable *keypolicy.KeyUnavailableError
	require.ErrorAs(t, call(), &unavailable)
	assert.Equal(t, keypolicy.StatusRevoked, unavailable.Status)

	rec, found, err := storeB.Load(ctx, "", "software", "kdf-base")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, keypolicy.StatusRevoked, rec.Status)
	assert.Equal(t, "compromised", rec.RevokeReason)
}

// An admission retried after a conflicting write checks the policy at the
// time of the retry: a policy that expired while it waited refuses the use.
func TestKeyUse_RetryChecksExpiryAtTheRetry(t *testing.T) {
	ctx := context.Background()
	shared := qrdbsdk.NewMemoryKVStore()
	kv := &beforeWriteKV{MemoryKVStore: shared}
	storeA, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	storeB, err := keypolicy.NewStore(dao.NewStoreFactory(shared))
	require.NoError(t, err)

	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(storeA)
	storeSymmetricKey(t, svc, "kdf-base")
	// The deadline is a whole second away at the least: time.Now().Unix()+1
	// can be a millisecond off near a second boundary, so the policy could
	// expire before A's first check and the conflict never happen. The
	// service has no clock seam, so the hook waits for the real deadline.
	expiresAt := time.Now().Add(2 * time.Second).Unix()
	_, err = svc.SetKeyPolicy(ctx, &transport.SetKeyPolicyRequest{
		Backend: "software", KeyID: "kdf-base", Policy: &transport.KeyPolicy{ExpiresAt: expiresAt},
	})
	require.NoError(t, err)

	// Between A's check and A's save the policy expires and instance B
	// charges a use, so A's save fails and A retries after the deadline.
	kv.hook = func() {
		time.Sleep(time.Until(time.Unix(expiresAt, 0)) + 10*time.Millisecond)
		rec, found, err := storeB.Load(ctx, "", "software", "kdf-base")
		require.NoError(t, err)
		require.True(t, found)
		expected := *rec
		expected.OperationCounts = maps.Clone(rec.OperationCounts)
		rec.Usage.Uses++
		swapped, err := storeB.CompareAndPut(ctx, "", &expected, rec)
		require.NoError(t, err)
		require.True(t, swapped)
	}
	kv.armed.Store(true)

	_, err = svc.DeriveKey(ctx, &transport.DeriveKeyRequest{
		Backend: "software", KeyID: "kdf-base", Algorithm: "hkdf", Hash: "SHA-256", KeyLength: 32, Info: []byte("ctx"),
	})
	require.False(t, kv.armed.Load(), "the interleaved charge never ran")
	var refused *keypolicy.PolicyDeniedError
	require.ErrorAs(t, err, &refused)
}

// TestKeyMetadataUpdate_DoesNotOverwriteAConcurrentUse proves a metadata
// change saved from a policy record read before another instance charged a
// use of the key keeps that charge: instance A reads the record, instance B
// charges one operation with a compare-and-swap, and A's save then holds both
// A's change and B's counters.
func TestKeyMetadataUpdate_DoesNotOverwriteAConcurrentUse(t *testing.T) {
	ctx := context.Background()
	shared := qrdbsdk.NewMemoryKVStore()
	kv := &beforeWriteKV{MemoryKVStore: shared}
	storeA, err := keypolicy.NewStore(dao.NewStoreFactory(kv))
	require.NoError(t, err)
	storeB, err := keypolicy.NewStore(dao.NewStoreFactory(shared))
	require.NoError(t, err)

	svc := setupDeriveService(t)
	svc.SetKeyPolicyStore(storeA)
	storeSymmetricKey(t, svc, "kdf-base")
	_, err = svc.DeriveKey(ctx, &transport.DeriveKeyRequest{
		Backend: "software", KeyID: "kdf-base", Algorithm: "hkdf", Hash: "SHA-256", KeyLength: 32, Info: []byte("ctx"),
	})
	require.NoError(t, err)

	before, found, err := storeB.Load(ctx, "", "software", "kdf-base")
	require.NoError(t, err)
	require.True(t, found)
	usedAt := time.Unix(before.LastUsedAt, 0).Add(time.Hour)

	// Instance B admits one more use through the guarded write, between A's
	// read and A's save.
	kv.hook = func() {
		rec, found, err := storeB.Load(ctx, "", "software", "kdf-base")
		require.NoError(t, err)
		require.True(t, found)
		expected := *rec
		expected.OperationCounts = maps.Clone(rec.OperationCounts)
		rec.Use(keypolicy.OpDeriveKey, 0, usedAt)
		swapped, err := storeB.CompareAndPut(ctx, "", &expected, rec)
		require.NoError(t, err)
		require.True(t, swapped)
	}
	kv.armed.Store(true)

	_, err = svc.UpdateKeyMetadata(ctx, &transport.UpdateKeyMetadataRequest{
		Backend: "software", KeyID: "kdf-base", Name: "renamed",
	})
	require.NoError(t, err)
	require.False(t, kv.armed.Load(), "the interleaved charge never ran")

	rec, found, err := storeB.Load(ctx, "", "software", "kdf-base")
	require.NoError(t, err)
	require.True(t, found)
	assert.Equal(t, "renamed", rec.DisplayName)
	assert.Equal(t, before.Usage.Uses+1, rec.Usage.Uses)
	assert.Equal(t, before.OperationCounts[keypolicy.OpDeriveKey]+1, rec.OperationCounts[keypolicy.OpDeriveKey])
	assert.Equal(t, usedAt.Unix(), rec.LastUsedAt)
}
