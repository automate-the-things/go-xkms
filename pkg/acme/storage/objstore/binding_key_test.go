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
	"encoding/json"
	"log/slog"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	xkmsstorage "github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/storage/kvadapter"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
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

// TestBindingKey_TenantBarrierNotLoaded: on a node whose registry places
// tenant barriers in the volume catalog, a tenant that has a barrier which is
// not loaded is refused, and a tenant without one is sealed on the system
// barrier. The registry's lookup gives the same error for both.
func TestBindingKey_TenantBarrierNotLoaded(t *testing.T) {
	node := newBarrierTenantNode(t)
	registry := node.BarrierRegistry()
	require.NotNil(t, registry)
	ctx, err := node.ServiceContext(t.Context())
	require.NoError(t, err)
	_, err = node.Services().Tenant.CreateTenant(ctx, "own-barrier", "Own Barrier",
		qrdbsdk.TenantIsolationBarrier, qrdbsdk.WithBarrierAutoUnseal(true), testutil.NoFirstAdmin())
	require.NoError(t, err)

	sealer, err := NewBarrierKeySealer(registry)
	require.NoError(t, err)
	envelope := func(tenantID string) sealedBindingKey {
		t.Helper()
		sealed, err := sealer.SealBindingKey(ctx, tenantID, "kid", testBindingKey)
		require.NoError(t, err)
		var out sealedBindingKey
		require.NoError(t, json.Unmarshal(sealed, &out))
		return out
	}
	require.True(t, envelope("own-barrier").TenantBarrier)

	// The barrier leaves the registry; the tenant's catalog record stays.
	require.NoError(t, registry.RemoveTenant("own-barrier"))
	for _, tenantID := range []string{"own-barrier", "no-barrier"} {
		_, err = registry.Tenant(tenantID)
		require.ErrorIs(t, err, seal.ErrTenantNotFound)
	}

	sealed, err := sealer.SealBindingKey(ctx, "own-barrier", "kid", testBindingKey)
	require.ErrorIs(t, err, errTenantBarrierNotLoaded)
	require.Empty(t, sealed)
	require.False(t, envelope("no-barrier").TenantBarrier)
}

// newBarrierTenantNode boots a real standalone node that hosts tenants with
// barriers of their own. A node serves a volume pool from the boot after the
// one that added it to the catalog, so the node is booted twice.
func newBarrierTenantNode(t *testing.T) *qrdbnode.Node {
	t.Helper()
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "pebble"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Storage.VolumePools = []qrdbsdk.DaemonVolumePoolConfig{{Name: "default", Path: t.TempDir()}}
	cfg.Seal.Enabled = true
	cfg.Seal.Strategy = string(seal.StrategyPassphrase)
	boot := func() *qrdbnode.Node {
		t.Helper()
		node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg, nil, serviceprincipal.Option(),
			qrdbnode.WithSealPassphrase([]byte("node-passphrase")),
			qrdbnode.WithTenantIsolation(),
			qrdbnode.WithDefaultTenantEntitlements(&qrdbsdk.Entitlements{
				AllowedIsolationModes:     []string{string(qrdbsdk.TenantIsolationBarrier)},
				AllowVolumeStorage:        true,
				AllowSystemManagedBarrier: true,
			}))
		require.NoError(t, err)
		return node
	}

	first := boot()
	services := first.Services()
	_, bootErr := qrdbsdk.FirstBootInitialize(context.Background(), qrdbsdk.FirstBootDependencies{
		Tenants: services.Tenant,
		Users:   services.User,
		Roles:   services.Role,
		Logger:  slog.New(slog.DiscardHandler),
	})
	admin := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(context.Background(), &qrdbsdk.Identity{
		Subject:  "pool-admin",
		TenantID: qrdbsdk.SystemTenantID,
		Roles:    []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)},
	}), qrdbsdk.SystemTenantID)
	_, createErr := first.Client().VolumePools().CreatePool(admin, &transport.CreateVolumePoolRequest{Name: "default"})
	require.NoError(t, first.Close())
	require.NoError(t, bootErr)
	require.NoError(t, createErr)

	node := boot()
	t.Cleanup(func() { require.NoError(t, node.Close()) })
	require.False(t, node.IsSealed())
	return node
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
