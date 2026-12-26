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

package nodebackup

import (
	"context"
	"log/slog"
	"os"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	"github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// TestStoreOwned_CoversEveryEntryOfANodeInUse opens a standalone node on each
// storage engine, uses the store features that write files, closes it and
// requires that Collect finds nothing unknown and nothing of go-xkms's own.
// It then names every storeOwned entry that no engine wrote, and accepts only
// those in unseen.
// unseen names the storeOwned entries a stopped standalone node need not have,
// with the reason each one stays in the list.
var unseen = map[string]string{
	"releasing": "holds a dropped object-storage database only until its namespace is released",
	"tenants":   "no writer found on a standalone node, and none ruled out",
}

func TestStoreOwned_CoversEveryEntryOfANodeInUse(t *testing.T) {
	seen := map[string]bool{}
	for _, engine := range []string{"pebble", "file", "objstore"} {
		t.Run(engine, func(t *testing.T) {
			dataDir := t.TempDir()
			// A node serves a volume pool from the start that follows the
			// pool's creation.
			node := storeNode(t, dataDir, engine)
			_, err := node.Client().VolumePools().CreatePool(storeContext(t, node), &transport.CreateVolumePoolRequest{
				Name: volumePool, Provider: "dir", CapacityBytes: 1 << 30,
			})
			require.NoError(t, err)
			require.NoError(t, node.Close())
			node = storeNode(t, dataDir, engine)
			useStore(t, node, engine)
			require.NoError(t, node.Close())

			found, err := os.ReadDir(dataDir)
			require.NoError(t, err)
			for _, de := range found {
				t.Logf("on disk: %s", de.Name())
				seen[de.Name()] = true
			}
			entries, err := Collect(dataDir)
			require.NoError(t, err)
			assert.Empty(t, entries, "the node alone writes store-owned entries only")
		})
	}
	for name := range storeOwned {
		if !seen[name] {
			why, explained := unseen[name]
			assert.True(t, explained, "no engine wrote the storeOwned entry %q", name)
			t.Logf("never seen: %s: %s", name, why)
		}
	}
}

// storeNode opens a standalone node on dataDir whose default database is on
// engine. The go-xkms configuration refuses objstore, so for that engine the
// test sets it on the daemon configuration go-xkms derives.
// volumePool is the volume pool go-xkms configures under the data directory.
const volumePool = "default"

// storeContext is a context of node's own service identity in the system
// tenant.
func storeContext(t *testing.T, node *qrdbnode.Node) context.Context {
	t.Helper()
	ctx, err := node.ServiceContext(qrdbsdk.ContextWithTenant(context.Background(), qrdbsdk.SystemTenantID))
	require.NoError(t, err)
	return ctx
}

func storeNode(t *testing.T, dataDir, engine string) *qrdbnode.Node {
	t.Helper()
	logger := slog.New(slog.DiscardHandler)
	cfg := bootConfig(t, dataDir)
	seal, err := embeddednode.ResolveNodeSeal(cfg, logger)
	require.NoError(t, err)
	daemon := embeddednode.EmbeddedNodeStorageConfig(cfg, seal)
	// The service identity may not drop a database, and which files a node
	// writes does not depend on who asks.
	daemon.Auth.Enabled = qrdbsdk.BoolPtr(false)
	// Both the node's own store and its default database are on engine.
	daemon.Storage.Backend = engine
	daemon.Databases[0].Backend = engine
	if engine == "objstore" {
		local := qrdbsdk.DaemonObjstoreConfig{Provider: "local"}
		daemon.Storage.Objstore = local
		daemon.Databases[0].Objstore = &local
	}
	require.NoError(t, embeddednode.ProvisionVolumePools(daemon))
	nodeOpts, serverOpts, err := embeddednode.NodeSealOptions(seal)
	require.NoError(t, err)
	// go-xkms's own default entitles a tenant to volume isolation but to no
	// volume pool, so a volume tenant needs one named here.
	nodeOpts = append(nodeOpts, qrdbnode.WithDefaultTenantEntitlements(&qrdbsdk.Entitlements{
		AllowedIsolationModes:     []string{string(qrdbsdk.TenantIsolationVolume), string(qrdbsdk.TenantIsolationBarrier)},
		AllowVolumeStorage:        true,
		AllowSystemManagedBarrier: true,
		AllowedVolumePools:        []string{volumePool},
	}))
	res, err := embeddednode.NewNode(context.Background(), &embeddednode.NodeOptions{
		QRDB:          daemon,
		Logger:        logger,
		NodeOptions:   nodeOpts,
		ServerOptions: serverOpts,
	})
	require.NoError(t, err)
	return res.Node
}

// useStore creates two databases and drops one, writes a vector and creates a
// tenant on its own volume and one behind its own barrier.
func useStore(t *testing.T, node *qrdbnode.Node, engine string) {
	t.Helper()
	ctx := storeContext(t, node)
	databases := node.Client().Database()
	for _, name := range []string{"kept", "gone"} {
		_, err := databases.CreateDatabase(ctx, transport.CreateDatabaseRequest{Name: name, Backend: engine})
		require.NoError(t, err)
	}
	require.NoError(t, databases.DropDatabase(ctx, "gone"))

	vectors := node.Client().Vector()
	_, err := vectors.CreateNamespace(ctx, &transport.CreateNamespaceRequest{
		Namespace: "embeddings", Dimension: 2, DistanceMetric: "cosine", IndexType: "flat",
	})
	require.NoError(t, err)
	_, err = vectors.UpsertVector(ctx, &transport.UpsertVectorRequest{
		Namespace: "embeddings", ID: 1, Vector: []float32{0.6, 0.8},
	})
	require.NoError(t, err)

	for _, isolation := range []qrdbsdk.TenantIsolationType{qrdbsdk.TenantIsolationVolume, qrdbsdk.TenantIsolationBarrier} {
		_, err = node.Services().Tenant.CreateTenant(ctx, string(isolation)+"-tenant", "Isolated tenant",
			isolation, qrdbsdk.WithBarrierAutoUnseal(true), testutil.NoFirstAdmin())
		require.NoError(t, err)
	}
}
