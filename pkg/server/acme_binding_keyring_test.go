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

package server

import (
	"context"
	"errors"
	"log/slog"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/jeremyhahn/go-qrdb/sdk/go/testutil/qrdbdharness"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/acme/entities"
	acmestorage "github.com/jeremyhahn/go-xkms/pkg/acme/storage"
	"github.com/jeremyhahn/go-xkms/pkg/acme/storage/objstore"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/seal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// bindingMACKey is a made-up MAC key, base64url of a readable sentinel.
const bindingMACKey = "bm90LWEta2V5LWJpbmRpbmcta2V5cmluZy10ZXN0"

// bindingClusterBudget bounds how long the three nodes may take to serve a
// call after they start or after one has left. The waits return as soon as
// their condition holds.
const bindingClusterBudget = 2 * time.Minute

// sealedBindingNodeConfig is the go-qrdb configuration of a node with a
// passphrase barrier, no network listener and no callers but its host.
func sealedBindingNodeConfig(t *testing.T) *qrdbsdk.DaemonConfig {
	t.Helper()
	cfg := &qrdbsdk.DaemonConfig{}
	cfg.Auth.Enabled = qrdbsdk.BoolPtr(false)
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "pebble"}}
	cfg.Seal.Enabled = true
	cfg.Seal.Strategy = string(seal.StrategyPassphrase)
	return cfg
}

// keyringOptions puts the node's data-encryption keyring under the go-xkms
// key-wrap provider, bound to kek.
func keyringOptions(s *Server, kek xkms.KeyWrapCipher) ([]qrdbserver.ServerOption, []qrdbnode.NodeOption) {
	serverOpts := []qrdbserver.ServerOption{s.keyWrapServerOption()}
	s.bindKeyWrap(kek)
	return serverOpts, []qrdbnode.NodeOption{
		serviceprincipal.Option(),
		qrdbnode.WithDEKProviderID(xkms.KeyWrapProviderID),
	}
}

// bindingStore is the ACME tenant's binding store of a server, built as xkmsd
// builds it: the server's datastore, and its keyring under its service
// context.
func bindingStore(t *testing.T, s *Server, tenantID string) interface {
	qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]
	acmestorage.BindingKeyOpener
} {
	t.Helper()
	sealer, err := objstore.NewKeyringKeySealer(s.QRDBClient().DEK(), s.SystemServiceContext())
	require.NoError(t, err)
	var store qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]
	eventually(t, "open the binding store", func(context.Context) error {
		// A member refuses its stores until it can confirm the cluster's
		// seal state with a quorum.
		ds, err := datastore.New(s.qrdbClient, config.DatastoreConfig{},
			datastore.WithCallContext(s.systemServiceContext()), datastore.WithClustered(true))
		if err != nil {
			return err
		}
		factory, err := objstore.NewTenantAwareFactory(ds.DAOFactory(), objstore.WithBindingKeySealer(sealer))
		if err != nil {
			return err
		}
		scoped, err := factory.ForTenant(tenantID)
		if err != nil {
			return err
		}
		store, err = scoped.ExternalAccountBindingDAO()
		return err
	})
	out, ok := store.(interface {
		qrdbsdk.GenericDAO[*entities.ExternalAccountBinding]
		acmestorage.BindingKeyOpener
	})
	require.True(t, ok)
	return out
}

// startBindingCluster starts three nodes in this process that form one
// cluster over mutually authenticated Raft. Each has a barrier of its own,
// under its own passphrase; the key that wraps the keyring is the one kek.
func startBindingCluster(t *testing.T, kek xkms.KeyWrapCipher) []*Server {
	t.Helper()
	const members = 3
	pki := t.TempDir()
	ca, err := qrdbdharness.NewCA(pki)
	require.NoError(t, err)
	ports, err := qrdbdharness.ReserveUDPPorts(members)
	require.NoError(t, err)
	addrs := make(map[uint64]string, members)
	identities := make(map[uint64]string, members)
	certs := make(map[uint64]*qrdbdharness.KeyPair, members)
	for i, port := range ports {
		id := uint64(i + 1)
		name := "node-" + strconv.FormatUint(id, 10)
		certs[id], err = ca.Issue(filepath.Join(pki, name),
			qrdbdharness.WithSubject(name, "raft"), qrdbdharness.WithServerAuth())
		require.NoError(t, err)
		identities[id], err = qrdbnode.MemberIdentityFromPEM(certs[id].CertPEM)
		require.NoError(t, err)
		addrs[id] = "127.0.0.1:" + strconv.Itoa(port)
	}

	servers := make([]*Server, members)
	errs := make([]error, members)
	var wg sync.WaitGroup
	for i := range servers {
		id := uint64(i + 1)
		var peers []string
		for other, identity := range identities {
			if other != id {
				peers = append(peers, strconv.FormatUint(other, 10)+"="+identity)
			}
		}
		cfg := sealedBindingNodeConfig(t)
		cfg.Raft.ReplicaID = id
		cfg.Raft.ShardID = 1
		cfg.Raft.RaftAddress = addrs[id]
		cfg.Raft.ListenAddress = addrs[id]
		cfg.Raft.MemberIdentities = strings.Join(peers, ",")

		s := &Server{config: &config.Config{}, logger: slog.New(slog.DiscardHandler), ctx: t.Context()}
		serverOpts, nodeOpts := keyringOptions(s, kek)
		nodeOpts = append(nodeOpts,
			qrdbnode.WithSealPassphrase([]byte("passphrase-of-node-"+strconv.FormatUint(id, 10))),
			qrdbnode.WithRaftMTLS(&qrdbnode.RaftMTLSConfig{CACert: ca.CertPEM, Cert: certs[id].CertPEM, Key: certs[id].KeyPEM}))
		servers[i] = s
		wg.Go(func() {
			node, err := qrdbnode.NewClusteredNode(context.Background(), cfg, addrs, serverOpts, nodeOpts...)
			if err != nil {
				errs[i] = err
				return
			}
			s.qrdbNode, s.qrdbClient = node, node.Client()
		})
	}
	wg.Wait()
	for i, s := range servers {
		// The last nodes to close have no quorum and may say so; the end of
		// the cluster is not under test.
		t.Cleanup(func() {
			if s.qrdbNode == nil {
				return
			}
			if err := s.qrdbNode.Close(); err != nil {
				t.Logf("close node %d: %v", i+1, err)
			}
		})
	}
	require.NoError(t, errors.Join(errs...))
	return servers
}

// eventually calls fn until it succeeds, and fails with its last error.
func eventually(t *testing.T, what string, fn func(context.Context) error) {
	t.Helper()
	ctx, cancel := context.WithTimeout(t.Context(), bindingClusterBudget)
	defer cancel()
	var last error
	for {
		err := fn(ctx)
		if err == nil {
			return
		}
		if ctx.Err() == nil || last == nil {
			last = err
		}
		select {
		case <-ctx.Done():
			t.Fatalf("%s: %v", what, last)
		case <-time.After(100 * time.Millisecond):
		}
	}
}

// TestBindingKeyring_ThreeNodes: in a cluster of three nodes, each with a
// barrier of its own, a binding made on one node is claimed through another,
// and bindings made on the first node are claimed after it is gone.
func TestBindingKeyring_ThreeNodes(t *testing.T) {
	const tenantID = "tenant-a"
	kek := &recordingKeyWrapCipher{}
	servers := startBindingCluster(t, kek)
	for i, s := range servers {
		require.False(t, s.qrdbNode.IsSealed(), "node %d", i+1)
	}

	// The barriers are separate: what one encrypts the others do not open.
	first := servers[0].qrdbNode.BarrierRegistry().SystemBarrier()
	sealed, err := first.Encrypt([]byte("one node's own"))
	require.NoError(t, err)
	opened, err := first.Decrypt(sealed)
	require.NoError(t, err)
	require.Equal(t, "one node's own", string(opened))
	for i, s := range servers[1:] {
		_, err := s.qrdbNode.BarrierRegistry().SystemBarrier().Decrypt(sealed)
		require.Error(t, err, "node %d", i+2)
	}

	binding := func(kid string) *entities.ExternalAccountBinding {
		return &entities.ExternalAccountBinding{
			ID: kid, TenantID: tenantID, MACKey: bindingMACKey, MACAlgorithm: "HS256", Status: entities.EABStatusActive,
		}
	}
	create := bindingStore(t, servers[0], tenantID)
	kids := []string{"kid-second", "kid-second-later", "kid-third-later"}
	for _, kid := range kids {
		eventually(t, "create "+kid, func(ctx context.Context) error {
			return create.Save(ctx, binding(kid))
		})
	}
	require.NotEmpty(t, kek.wrappedUnder(), "the keyring is under the go-xkms key")

	// claim does what new-account does with a binding: read it, open its
	// key, and mark it used in one conditional write.
	claim := func(s *Server, kid string) {
		t.Helper()
		store := bindingStore(t, s, tenantID)
		eventually(t, "claim "+kid, func(ctx context.Context) error {
			stored, err := store.Get(ctx, entities.StringToEntityID(kid))
			if err != nil {
				return err
			}
			assert.Empty(t, stored.MACKey)
			key, err := store.OpenMACKey(ctx, stored)
			if err != nil {
				return err
			}
			require.Equal(t, bindingMACKey, key)
			next := *stored
			next.MarkUsed(7)
			swapped, err := store.CompareAndSwap(ctx, stored, &next)
			if err == nil {
				require.True(t, swapped)
			}
			return err
		})
	}
	claim(servers[1], "kid-second")

	// A ciphertext copied to another binding does not open there.
	store := bindingStore(t, servers[1], tenantID)
	moved, err := store.Get(t.Context(), entities.StringToEntityID("kid-second"))
	require.NoError(t, err)
	moved.ID = "kid-second-later"
	_, err = store.OpenMACKey(t.Context(), moved)
	require.ErrorContains(t, err, "failed authentication")

	gone := servers[0].qrdbNode
	servers[0].qrdbNode = nil
	require.NoError(t, gone.Close())
	claim(servers[1], "kid-second-later")
	claim(servers[2], "kid-third-later")
}

// TestBindingKeyring_TenantWithItsOwnBarrier: the record of a tenant that has
// a barrier of its own is in the system tenant's store, so its key is under
// the system tenant's keyring, and opens whether that barrier is there or not.
func TestBindingKeyring_TenantWithItsOwnBarrier(t *testing.T) {
	kek := &recordingKeyWrapCipher{}
	s := newBarrierTenantServer(t, kek)
	ctx, err := s.qrdbNode.ServiceContext(t.Context())
	require.NoError(t, err)
	_, err = s.qrdbNode.Services().Tenant.CreateTenant(ctx, "own-barrier", "Own Barrier",
		qrdbsdk.TenantIsolationBarrier, qrdbsdk.WithBarrierAutoUnseal(true), testutil.NoFirstAdmin())
	require.NoError(t, err)
	registry := s.qrdbNode.BarrierRegistry()
	_, err = registry.Tenant("own-barrier")
	require.NoError(t, err)

	sealer, err := objstore.NewKeyringKeySealer(s.QRDBClient().DEK(), s.SystemServiceContext())
	require.NoError(t, err)
	sealed, err := sealer.SealBindingKey(t.Context(), "own-barrier", "kid", bindingMACKey)
	require.NoError(t, err)
	assert.NotContains(t, string(sealed), bindingMACKey)
	assert.Equal(t, []string{qrdbsdk.SystemTenantID}, kek.wrappedUnder())

	require.NoError(t, registry.RemoveTenant("own-barrier"))
	_, err = registry.Tenant("own-barrier")
	require.ErrorIs(t, err, seal.ErrTenantNotFound)
	key, err := sealer.OpenBindingKey(t.Context(), "own-barrier", "kid", sealed)
	require.NoError(t, err)
	assert.Equal(t, bindingMACKey, key)
	_, err = sealer.OpenBindingKey(t.Context(), "no-barrier", "kid", sealed)
	require.ErrorContains(t, err, "failed authentication")
}

// TestBindingKeyring_Unavailable: a keyring whose wrapping key cannot be used
// refuses the binding key with an error.
func TestBindingKeyring_Unavailable(t *testing.T) {
	s := newBarrierTenantServer(t, nil)
	sealer, err := objstore.NewKeyringKeySealer(s.QRDBClient().DEK(), s.SystemServiceContext())
	require.NoError(t, err)
	sealed, err := sealer.SealBindingKey(t.Context(), "tenant-a", "kid", bindingMACKey)
	require.ErrorIs(t, err, xkms.ErrKeyWrapUnbound)
	assert.Empty(t, sealed)
}

// newBarrierTenantServer returns a server over a real standalone node that
// hosts tenants with barriers of their own. A node serves a volume pool from
// the boot after the one that added it to the catalog, so the node is booted
// twice.
func newBarrierTenantServer(t *testing.T, kek xkms.KeyWrapCipher) *Server {
	t.Helper()
	cfg := sealedBindingNodeConfig(t)
	cfg.Storage.VolumePools = []qrdbsdk.DaemonVolumePoolConfig{{Name: "default", Path: t.TempDir()}}
	boot := func() *Server {
		t.Helper()
		s := &Server{config: &config.Config{}, logger: slog.New(slog.DiscardHandler), ctx: t.Context()}
		serverOpts, nodeOpts := keyringOptions(s, kek)
		node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg, serverOpts, append(nodeOpts,
			qrdbnode.WithSealPassphrase([]byte("node-passphrase")),
			qrdbnode.WithTenantIsolation(),
			qrdbnode.WithDefaultTenantEntitlements(&qrdbsdk.Entitlements{
				AllowedIsolationModes:     []string{string(qrdbsdk.TenantIsolationBarrier)},
				AllowVolumeStorage:        true,
				AllowSystemManagedBarrier: true,
			}))...)
		require.NoError(t, err)
		s.qrdbNode, s.qrdbClient = node, node.Client()
		return s
	}

	first := boot()
	services := first.qrdbNode.Services()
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
	_, createErr := first.qrdbClient.VolumePools().CreatePool(admin, &qrdbtransport.CreateVolumePoolRequest{Name: "default"})
	require.NoError(t, first.qrdbNode.Close())
	require.NoError(t, bootErr)
	require.NoError(t, createErr)

	s := boot()
	t.Cleanup(func() { require.NoError(t, s.qrdbNode.Close()) })
	require.False(t, s.qrdbNode.IsSealed())
	return s
}
