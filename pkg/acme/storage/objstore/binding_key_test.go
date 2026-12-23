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

package objstore

import (
	"bytes"
	"context"
	"encoding/base64"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/barriertest"
)

const testBindingKey = "MDEyMzQ1Njc4OWFiY2RlZjAxMjM0NTY3ODlhYmNkZWY"

// bindingKeyFixture is a tenant-aware factory over a raw store the test can
// read, sealing on a real barrier registry.
type bindingKeyFixture struct {
	raw      xkmsstorage.Backend
	registry *seal.BarrierRegistry
	factory  *TenantAwareFactory
}

func newBindingKeyFixture(t *testing.T) *bindingKeyFixture {
	t.Helper()
	raw := xkmsstorage.NewMemory()
	kv, err := kvadapter.New(raw)
	require.NoError(t, err)
	registry := barriertest.NewRegistry(t)
	sealer, err := NewBarrierKeySealer(registry)
	require.NoError(t, err)
	factory, err := NewTenantAwareFactoryFromKVStore(kv, WithBindingKeySealer(sealer))
	require.NoError(t, err)
	return &bindingKeyFixture{raw: raw, registry: registry, factory: factory}
}

func (f *bindingKeyFixture) dao(t *testing.T, tenantID string) *bindingDAO {
	t.Helper()
	var factory storage.Factory = f.factory
	if tenantID != "" {
		scoped, err := f.factory.ForTenant(tenantID)
		require.NoError(t, err)
		factory = scoped
	}
	d, err := factory.ExternalAccountBindingDAO()
	require.NoError(t, err)
	return d.(*bindingDAO)
}

func testBinding(tenantID, kid string) *entities.ExternalAccountBinding {
	return &entities.ExternalAccountBinding{
		ID: kid, TenantID: tenantID, MACKey: testBindingKey, MACAlgorithm: "HS256", Status: entities.EABStatusActive,
	}
}

// requireNoClearKey reads every raw value of the store and requires that the
// binding is there and its MAC key is not, in either encoding.
func requireNoClearKey(t *testing.T, raw xkmsstorage.Backend, kid string) {
	t.Helper()
	decoded, err := base64.RawURLEncoding.DecodeString(testBindingKey)
	require.NoError(t, err)
	keys, err := raw.List(context.Background(), "")
	require.NoError(t, err)
	found := false
	for _, key := range keys {
		value, err := raw.Get(context.Background(), key)
		require.NoError(t, err)
		found = found || bytes.Contains(value, []byte(kid))
		assert.False(t, bytes.Contains(value, []byte(testBindingKey)), "%s holds the MAC key", key)
		assert.False(t, bytes.Contains(value, decoded), "%s holds the decoded MAC key", key)
	}
	require.True(t, found, "the binding's raw record was read")
}

// TestBindingKey_StoredEncrypted: on every write path the raw record holds no
// MAC key, and the key opens again from the record read back.
func TestBindingKey_StoredEncrypted(t *testing.T) {
	ctx := context.Background()
	writes := map[string]func(*bindingDAO, *entities.ExternalAccountBinding) error{
		"Save": func(d *bindingDAO, b *entities.ExternalAccountBinding) error { return d.Save(ctx, b) },
		"SaveIfAbsent": func(d *bindingDAO, b *entities.ExternalAccountBinding) error {
			_, err := d.SaveIfAbsent(ctx, b)
			return err
		},
	}
	f := newBindingKeyFixture(t)
	barriertest.RegisterTenant(t, f.registry, "own-barrier")
	for name, write := range writes {
		for _, tenantID := range []string{"", "no-barrier", "own-barrier"} {
			t.Run(name+"/"+tenantID, func(t *testing.T) {
				kid := "kid-" + name + "-" + tenantID
				d := f.dao(t, tenantID)
				require.NoError(t, write(d, testBinding(tenantID, kid)))
				requireNoClearKey(t, f.raw, kid)

				stored, err := d.Get(ctx, entities.StringToEntityID(kid))
				require.NoError(t, err)
				assert.Empty(t, stored.MACKey, "a read does not open the key")
				key, err := d.OpenMACKey(stored)
				require.NoError(t, err)
				assert.Equal(t, testBindingKey, key)

				// A status change is one conditional write on the record.
				next := *stored
				next.MarkUsed(7)
				swapped, err := d.CompareAndSwap(ctx, stored, &next)
				require.NoError(t, err)
				assert.True(t, swapped)
				requireNoClearKey(t, f.raw, kid)
			})
		}
	}
}

// TestBindingKey_LaterTenantBarrier: a key sealed before its tenant had a
// barrier still opens once the tenant has one.
func TestBindingKey_LaterTenantBarrier(t *testing.T) {
	ctx := context.Background()
	f := newBindingKeyFixture(t)
	d := f.dao(t, "late")
	binding := testBinding("late", "kid-late")
	require.NoError(t, d.Save(ctx, binding))
	barriertest.RegisterTenant(t, f.registry, "late")
	key, err := d.OpenMACKey(binding)
	require.NoError(t, err)
	assert.Equal(t, testBindingKey, key)
}

// TestBindingKey_Refusals: a key is never written in the clear, and never
// opened for a binding or tenant it was not sealed for.
func TestBindingKey_Refusals(t *testing.T) {
	ctx := context.Background()
	f := newBindingKeyFixture(t)
	barriertest.RegisterTenant(t, f.registry, "tenant-a")
	d := f.dao(t, "tenant-a")
	binding := testBinding("tenant-a", "kid-a")
	require.NoError(t, d.Save(ctx, binding))

	t.Run("another binding", func(t *testing.T) {
		other := *binding
		other.ID = "kid-b"
		_, err := d.OpenMACKey(&other)
		require.ErrorIs(t, err, ErrBindingKeyMismatch)
	})
	t.Run("another tenant", func(t *testing.T) {
		other := *binding
		other.TenantID = "tenant-b"
		_, err := d.OpenMACKey(&other)
		require.ErrorIs(t, err, seal.ErrTenantNotFound)
	})
	t.Run("a sealed tenant barrier is not replaced by the system barrier", func(t *testing.T) {
		tb, err := f.registry.Tenant("tenant-a")
		require.NoError(t, err)
		require.NoError(t, tb.Barrier().Seal())
		_, err = d.OpenMACKey(binding)
		require.ErrorIs(t, err, seal.ErrSealed)
		require.ErrorIs(t, d.Save(ctx, testBinding("tenant-a", "kid-c")), seal.ErrSealed)
	})
	t.Run("a record without an encrypted key", func(t *testing.T) {
		_, err := d.OpenMACKey(&entities.ExternalAccountBinding{ID: "old"})
		require.ErrorIs(t, err, ErrBindingKeyNotSealed)
	})
	t.Run("no sealer", func(t *testing.T) {
		kv, err := kvadapter.New(xkmsstorage.NewMemory())
		require.NoError(t, err)
		factory, err := NewFactoryFromKVStore(kv)
		require.NoError(t, err)
		unsealed, err := factory.ExternalAccountBindingDAO()
		require.NoError(t, err)
		require.ErrorIs(t, unsealed.Save(ctx, testBinding("", "kid-n")), ErrNoBindingKeySealer)
		_, err = unsealed.SaveIfAbsent(ctx, testBinding("", "kid-n"))
		require.ErrorIs(t, err, ErrNoBindingKeySealer)
		_, err = unsealed.(storage.BindingKeyOpener).OpenMACKey(binding)
		require.ErrorIs(t, err, ErrNoBindingKeySealer)
	})
	t.Run("no registry", func(t *testing.T) {
		_, err := NewBarrierKeySealer(nil)
		require.ErrorIs(t, err, seal.ErrNilSystemBarrier)
	})
}
