package xkms

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/dao"
	"github.com/jeremyhahn/go-xkms/pkg/keypolicy"
)

// A use in flight when the key is deleted must not recreate the deleted
// key's policy record at the old version: a replacement key with the same ID
// starts from version 1 with no inherited uses.
func TestKeyUse_DoesNotRecreateADeletedKeysRecord(t *testing.T) {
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
	_, err = svc.RotateKey(ctx, &transport.RotateKeyRequest{Backend: "software", KeyID: "kdf-base"})
	require.NoError(t, err)
	require.NoError(t, call())

	k, err := svc.resolveKeyIn(ctx, "test", "software", "", "kdf-base")
	require.NoError(t, err)
	// Another instance deletes the key between this use's resolution and
	// its charge.
	kv.hook = func() {
		require.NoError(t, svc.deleteAllVersions(ctx, k))
		require.NoError(t, storeB.Delete(ctx, "", "software", "kdf-base"))
	}
	kv.armed.Store(true)
	require.Error(t, call(), "a use of a key deleted in flight")

	_, found, err := storeB.Load(ctx, "", "software", "kdf-base")
	require.NoError(t, err)
	assert.False(t, found, "the deleted key's record was recreated")

	storeSymmetricKey(t, svc, "kdf-base")
	require.NoError(t, call())
	rec, found, err := storeB.Load(ctx, "", "software", "kdf-base")
	require.NoError(t, err)
	require.True(t, found)
	assert.EqualValues(t, 1, rec.Usage.Version)
	assert.EqualValues(t, 1, rec.Usage.Uses)
}
