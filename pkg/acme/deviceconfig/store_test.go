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

package deviceconfig

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func newTestStore(t *testing.T) *Store {
	t.Helper()
	kv, err := kvadapter.New(storage.NewMemory())
	require.NoError(t, err)
	daos := qrdbsdk.NewDAOFactoryWithConfig(&qrdbsdk.DAOFactoryConfig{
		KVStoreProvider: func(uint64) qrdbsdk.KVStore { return kv },
	})
	s, err := NewStore(daos)
	require.NoError(t, err)
	return s
}

func TestNewStore_NilFactory(t *testing.T) {
	_, err := NewStore(nil)
	assert.Error(t, err)
}

func TestStore_PutGetDelete(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	ek := newECDSAKey(t)

	cfg := &DeviceConfiguration{
		TenantID:    "tenant-a",
		MAC:         "AA-BB-CC-DD-EE-FF",
		EKPublicKey: pkixDER(t, ek),
		Template:    []byte("hostname: device-1\n"),
	}
	require.NoError(t, s.Put(ctx, cfg))
	id := cfg.EntityID()
	require.NotZero(t, id)

	got, err := s.Get(ctx, "tenant-a", id)
	require.NoError(t, err)
	assert.Equal(t, "aa:bb:cc:dd:ee:ff", got.MAC)
	assert.Equal(t, cfg.Template, got.Template)
	assert.Equal(t, cfg.EKPublicKey, got.EKPublicKey)

	_, err = s.Get(ctx, "tenant-b", id)
	assert.ErrorIs(t, err, ErrNoConfiguration, "other tenant")
	assert.ErrorIs(t, s.Delete(ctx, "tenant-b", id), ErrNoConfiguration, "other tenant cannot delete")

	require.NoError(t, s.Delete(ctx, "tenant-a", id))
	_, err = s.Get(ctx, "tenant-a", id)
	assert.ErrorIs(t, err, ErrNoConfiguration)
	assert.ErrorIs(t, s.Delete(ctx, "tenant-a", id), ErrNoConfiguration)
}


func TestStore_EntityIDReadBeforePutGetsTheRecord(t *testing.T) {
	ctx := context.Background()
	for _, mac := range []string{"AA:BB:CC:DD:EE:FF", "aa-bb-cc-dd-ee-ff", "AABBCCDDEEFF", "aabb.ccdd.eeff"} {
		t.Run(mac, func(t *testing.T) {
			s := newTestStore(t)
			cfg := &DeviceConfiguration{
				TenantID:    "tenant-a",
				MAC:         mac,
				EKPublicKey: pkixDER(t, newECDSAKey(t)),
				Template:    []byte("hostname: device-1\n"),
			}
			before := cfg.EntityID()
			require.NotZero(t, before)
			require.NoError(t, s.Put(ctx, cfg))
			assert.Equal(t, before, cfg.EntityID(), "Put keeps the ID read before it")

			got, err := s.Get(ctx, "tenant-a", before)
			require.NoError(t, err)
			assert.Equal(t, cfg.Template, got.Template)
		})
	}
}

func TestStore_PutRefusesInvalid(t *testing.T) {
	s := newTestStore(t)
	err := s.Put(context.Background(), &DeviceConfiguration{TenantID: "tenant-a", MAC: "nope", EKDigest: pkixDigest(t, newECDSAKey(t))})
	assert.ErrorIs(t, err, ErrInvalidMAC)
}

func TestStore_Lookup(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	ecKey := newECDSAKey(t)
	rsaKey := newRSAKey(t)
	other := newECDSAKey(t)
	mac := mustMAC(t, "aa:bb:cc:dd:ee:ff")

	byKey := &DeviceConfiguration{TenantID: "tenant-a", MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: pkixDER(t, ecKey), Template: []byte("a")}
	byDigest := &DeviceConfiguration{TenantID: "tenant-a", MAC: "aa:bb:cc:dd:ee:ff", EKDigest: pkixDigest(t, rsaKey), Template: []byte("b")}
	require.NoError(t, s.Put(ctx, byKey))
	require.NoError(t, s.Put(ctx, byDigest))

	got, err := s.Lookup(ctx, "tenant-a", ecKey, mac)
	require.NoError(t, err)
	assert.Equal(t, []byte("a"), got.Template)

	got, err = s.Lookup(ctx, "tenant-a", rsaKey, mac)
	require.NoError(t, err)
	assert.Equal(t, []byte("b"), got.Template)

	_, err = s.Lookup(ctx, "tenant-a", other, mac)
	assert.ErrorIs(t, err, ErrNoConfiguration, "different key")
	_, err = s.Lookup(ctx, "tenant-a", ecKey, mustMAC(t, "aa:bb:cc:dd:ee:00"))
	assert.ErrorIs(t, err, ErrNoConfiguration, "different MAC")
	_, err = s.Lookup(ctx, "tenant-a", nil, mac)
	assert.ErrorIs(t, err, ErrNoConfiguration, "nil key")
	_, err = s.Lookup(ctx, "tenant-b", ecKey, mac)
	assert.ErrorIs(t, err, ErrNoConfiguration, "other tenant")
}

func TestStore_TenantIsolation(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	ek := newECDSAKey(t)
	mac := mustMAC(t, "aa:bb:cc:dd:ee:ff")

	a := &DeviceConfiguration{TenantID: "tenant-a", MAC: mac.String(), EKPublicKey: pkixDER(t, ek), Template: []byte("a")}
	require.NoError(t, s.Put(ctx, a))

	_, err := s.Lookup(ctx, "tenant-b", ek, mac)
	assert.ErrorIs(t, err, ErrNoConfiguration)

	// The same device defined by tenant B is a separate record.
	b := &DeviceConfiguration{TenantID: "tenant-b", MAC: mac.String(), EKPublicKey: pkixDER(t, ek), Template: []byte("b")}
	require.NoError(t, s.Put(ctx, b))
	assert.NotEqual(t, a.EntityID(), b.EntityID())

	got, err := s.Lookup(ctx, "tenant-a", ek, mac)
	require.NoError(t, err)
	assert.Equal(t, []byte("a"), got.Template)
	got, err = s.Lookup(ctx, "tenant-b", ek, mac)
	require.NoError(t, err)
	assert.Equal(t, []byte("b"), got.Template)
}

func TestStore_PutRefusesDuplicate(t *testing.T) {
	ctx := context.Background()
	s := newTestStore(t)
	ek := newECDSAKey(t)

	first := &DeviceConfiguration{TenantID: "tenant-a", MAC: "aa:bb:cc:dd:ee:ff", EKPublicKey: pkixDER(t, ek), Template: []byte("first")}
	require.NoError(t, s.Put(ctx, first))

	same := &DeviceConfiguration{TenantID: "tenant-a", MAC: "AA:BB:CC:DD:EE:FF", EKPublicKey: pkixDER(t, ek), Template: []byte("second")}
	assert.ErrorIs(t, s.Put(ctx, same), ErrDuplicateConfiguration)

	// The same EK given as its digest names the same device.
	byDigest := &DeviceConfiguration{TenantID: "tenant-a", MAC: "aa:bb:cc:dd:ee:ff", EKDigest: pkixDigest(t, ek), Template: []byte("third")}
	assert.ErrorIs(t, s.Put(ctx, byDigest), ErrDuplicateConfiguration)

	got, err := s.Lookup(ctx, "tenant-a", ek, mustMAC(t, "aa:bb:cc:dd:ee:ff"))
	require.NoError(t, err)
	assert.Equal(t, []byte("first"), got.Template, "the first record is kept")
}
