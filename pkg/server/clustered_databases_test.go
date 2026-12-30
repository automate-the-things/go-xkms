//go:build raft && tpm_simulator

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

package server

import (
	"net"
	"testing"

	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/attestation/truststore"
	"github.com/jeremyhahn/go-xkms/pkg/certstore"
	"github.com/jeremyhahn/go-xkms/pkg/config"
	"github.com/jeremyhahn/go-xkms/pkg/datastore"
	sshrecords "github.com/jeremyhahn/go-xkms/pkg/ssh/records"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestClusteredDatabases_CAAndTrustRootsAreUnderTheBarrier starts xkmsd as a
// cluster member and proves that the CA's and the trust roots' databases are
// on Raft and that a record of either is not in the clear anywhere under the
// member's data directory, the Raft log included. The run without a barrier
// is the control: there the scan finds both records.
func TestClusteredDatabases_CAAndTrustRootsAreUnderTheBarrier(t *testing.T) {
	sentinels := map[string][]byte{
		certstore.DatabaseName:  []byte("clustered-ca-record-sentinel-4105"),
		truststore.DatabaseName: []byte("clustered-trust-root-sentinel-4105"),
	}

	for _, tc := range []struct {
		name    string
		barrier config.BarrierConfig
		clear   bool
	}{
		{name: "barrier", barrier: config.BarrierConfig{Enabled: true, Strategy: "tpm2"}},
		{name: "no barrier (control)", clear: true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			xkms.Reset()
			t.Cleanup(xkms.Reset)
			cfg := qrdbBarrierConfig(t)
			cfg.Barrier = tc.barrier
			cfg.Backends.TPM2 = &config.TPM2Config{UseSimulator: true}
			cfg.Cluster = singleMemberCluster(t)

			server, err := newServerWithCleanup(t, cfg)
			require.NoError(t, err)
			ds := server.Datastore()
			callCtx, err := server.qrdbNode.ServiceContext(t.Context())
			require.NoError(t, err)
			for name, sentinel := range sentinels {
				info, err := ds.Client().Database().GetDatabase(callCtx, name)
				require.NoError(t, err)
				assert.Equal(t, "raft", info.Backend, name)

				kv, err := ds.DatabaseKVStore(t.Context(), name)
				require.NoError(t, err)
				require.NoError(t, kv.Put(t.Context(), "sentinel", sentinel))
			}
			require.NoError(t, server.Shutdown())

			for name, sentinel := range sentinels {
				assert.Equal(t, tc.clear, dirContainsBytes(t, cfg.Datastore.Path, sentinel),
					"record of %s in the clear on disk", name)
			}
		})
	}
}

// TestClusteredDatabases_ARecordedDatabaseIsReadBack covers a member whose
// databases exist already: it starts again on its own data directory, and it
// refuses, by name, a database recorded on a backend one member alone serves.
// Both read the record as the node's service principal.
func TestClusteredDatabases_ARecordedDatabaseIsReadBack(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{}
	cfg.Cluster = singleMemberCluster(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	kv, err := server.Datastore().DatabaseKVStore(t.Context(), truststore.DatabaseName)
	require.NoError(t, err)
	require.NoError(t, kv.Put(t.Context(), "kept", []byte("over the restart")))
	require.NoError(t, server.Shutdown())
	xkms.Reset()

	server, err = newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	kv, err = server.Datastore().DatabaseKVStore(t.Context(), truststore.DatabaseName)
	require.NoError(t, err)
	got, err := kv.Get(t.Context(), "kept")
	require.NoError(t, err)
	assert.Equal(t, []byte("over the restart"), got)

	callCtx, err := server.qrdbNode.ServiceContext(t.Context())
	require.NoError(t, err)
	_, err = server.Datastore().Client().Database().CreateDatabase(callCtx,
		qrdbtransport.CreateDatabaseRequest{Name: "one-member", Backend: "memory"})
	require.NoError(t, err)
	_, err = server.Datastore().DatabaseKVStore(t.Context(), "one-member")
	var local *datastore.ErrDatabaseNotClustered
	require.ErrorAs(t, err, &local)
	assert.Equal(t, "one-member", local.Name)
	assert.Equal(t, "memory", local.Backend)
}

// TestClusteredDatabases_StartRefusesALocalDatabaseNothingOpens restarts a
// member that has two databases recorded on a local backend. No feature opens
// either at start, and the member does not start: the error names both.
func TestClusteredDatabases_StartRefusesALocalDatabaseNothingOpens(t *testing.T) {
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	cfg := qrdbBarrierConfig(t)
	cfg.Barrier = config.BarrierConfig{}
	cfg.Cluster = singleMemberCluster(t)

	server, err := newServerWithCleanup(t, cfg)
	require.NoError(t, err)
	callCtx, err := server.qrdbNode.ServiceContext(t.Context())
	require.NoError(t, err)
	want := map[string]string{sshrecords.DatabaseName: "pebble", "one-member": "file"}
	for name, backend := range want {
		_, err = server.Datastore().Client().Database().CreateDatabase(callCtx,
			qrdbtransport.CreateDatabaseRequest{Name: name, Backend: backend})
		require.NoError(t, err)
	}
	require.NoError(t, server.Shutdown())
	xkms.Reset()

	_, err = newServerWithCleanup(t, cfg)
	var refused *ErrStorageCreate
	require.ErrorAs(t, err, &refused)
	joined, ok := refused.Err.(interface{ Unwrap() []error })
	require.True(t, ok, "one error for each database: %v", refused.Err)
	got := map[string]string{}
	for _, cause := range joined.Unwrap() {
		var local *datastore.ErrDatabaseNotClustered
		require.ErrorAs(t, cause, &local)
		got[local.Name] = local.Backend
	}
	assert.Equal(t, want, got)
	for name := range want {
		assert.ErrorContains(t, err, name)
	}
}

// singleMemberCluster returns the configuration of a cluster whose one member
// is this node, on a free loopback port.
func singleMemberCluster(t *testing.T) config.ClusterConfig {
	t.Helper()
	probe, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	addr := probe.Addr().String()
	require.NoError(t, probe.Close())
	return config.ClusterConfig{Enabled: true, NodeID: 1, ShardID: 1, RaftAddress: addr, Peers: "1=" + addr}
}
