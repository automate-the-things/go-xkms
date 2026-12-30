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

//go:build raft

package datastore

import (
	"net"
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode"
)

// TestCreateDatabase_OnARunningMember proves the rule on a real cluster
// member, as the member's own principal: a create on a local backend is
// refused and leaves no record, and one on Raft is recorded there.
func TestCreateDatabase_OnARunningMember(t *testing.T) {
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := probe.Addr().String()
	require.NoError(t, probe.Close())

	qcfg := &qrdbsdk.DaemonConfig{}
	qcfg.Raft.DataDir = t.TempDir()
	qcfg.Raft.ReplicaID = 1
	qcfg.Raft.ShardID = 1
	qcfg.Raft.RaftAddress = addr
	qcfg.Raft.Peers = "1=" + addr
	qcfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	res, err := embeddednode.NewNode(t.Context(), &embeddednode.NodeOptions{
		QRDB:    qcfg,
		Cluster: embeddednode.ClusterOptions{Enabled: true, NodeID: 1, RaftAddress: addr, Peers: "1=" + addr},
		Logger:  testLogger(),
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, res.Node.Close()) })
	client := res.Node.Client()
	ctx, err := res.Node.ServiceContext(t.Context())
	require.NoError(t, err)
	require.Eventually(t, func() bool {
		_, elected, leaderErr := client.Cluster().Leader(ctx, 1)
		return leaderErr == nil && elected
	}, 30*time.Second, 100*time.Millisecond)

	for _, backend := range []string{"memory", "file", "pebble"} {
		var refused *ErrDatabaseNotClustered
		require.ErrorAs(t, createDatabase(ctx, client, true, "one-member", backend), &refused)
		assert.Equal(t, backend, refused.Backend)
	}
	recorded, err := client.Database().ListDatabases(ctx)
	require.NoError(t, err)
	for _, db := range recorded {
		assert.NotEqual(t, "one-member", db.Name)
	}

	ds, err := New(client, config.DatastoreConfig{Engine: "pebble"},
		WithCallContext(res.Node.ServiceContext), WithClustered(true))
	require.NoError(t, err)
	_, err = ds.DatabaseKVStore(t.Context(), "every-member")
	require.NoError(t, err)
	info, err := client.Database().GetDatabase(ctx, "every-member")
	require.NoError(t, err)
	assert.Equal(t, "raft", info.Backend)
}
