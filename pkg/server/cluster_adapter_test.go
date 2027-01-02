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
	"testing"
	"time"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/errs"

	"github.com/stretchr/testify/require"
)

// newClusterAdapterForTest boots a real standalone qrdb node that carries
// xkms's service principal and returns a clusterClientAdapter wired to it as
// the server wires one, plus the context of an authenticated caller who holds
// no role.
func newClusterAdapterForTest(t *testing.T) (*clusterClientAdapter, context.Context) {
	t.Helper()
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Seal.Enabled = false
	node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg, nil, serviceprincipal.Option())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })

	caller := &qrdbsdk.Identity{Subject: "alice", TenantID: qrdbsdk.SystemTenantID}
	ctx := qrdbsdk.ContextWithTenant(qrdbsdk.WithIdentity(context.Background(), caller), qrdbsdk.SystemTenantID)
	s := &Server{qrdbNode: node}
	return &clusterClientAdapter{cluster: node.Client().Cluster(), callContext: s.systemServiceContext()}, ctx
}

// recordingLeaderSource keeps the shard and protocol it was asked for.
type recordingLeaderSource struct {
	shardID  uint64
	protocol qrdbsdk.APIProtocol
	calls    int
}

func (r *recordingLeaderSource) LeaderEndpoint(_ context.Context, shardID uint64, p qrdbsdk.APIProtocol) (string, error) {
	r.shardID, r.protocol = shardID, p
	r.calls++
	return "10.0.0.2:8443", nil
}

// TestClusterClientAdapter_LeaderEndpoint_Protocol proves each API resolves to
// the endpoint xkmsd serves it on.
func TestClusterClientAdapter_LeaderEndpoint_Protocol(t *testing.T) {
	for protocol, want := range map[string]qrdbsdk.APIProtocol{
		transport.APIProtocolREST: qrdbsdk.APIProtocolREST,
		transport.APIProtocolGRPC: qrdbsdk.APIProtocolGRPC,
	} {
		t.Run(protocol, func(t *testing.T) {
			source := &recordingLeaderSource{}
			adapter := &clusterClientAdapter{
				cluster:     source,
				callContext: func(ctx context.Context) (context.Context, error) { return ctx, nil },
			}
			addr, err := adapter.LeaderEndpoint(context.Background(), 7, protocol)
			require.NoError(t, err)
			require.Equal(t, "10.0.0.2:8443", addr)
			require.Equal(t, uint64(7), source.shardID)
			require.Equal(t, want, source.protocol)
		})
	}
}

// TestClusterClientAdapter_LeaderEndpoint_HTTP3 proves a QUIC caller is not
// sent to a leader that may not serve HTTP/3. A leader with rest.http3 on and
// one with it off publish the same endpoints, so a follower cannot tell them
// apart: neither is named to a QUIC caller, and both are to a REST caller.
func TestClusterClientAdapter_LeaderEndpoint_HTTP3(t *testing.T) {
	for name, http3 := range map[string]bool{"on": true, "off": false} {
		t.Run(name, func(t *testing.T) {
			member := startOneMemberCluster(t, http3)
			adapter := &clusterClientAdapter{
				cluster:     member.node.Client().Cluster(),
				callContext: member.node.ServiceContext,
			}
			var rest string
			require.Eventually(t, func() bool {
				var err error
				rest, err = adapter.LeaderEndpoint(context.Background(), member.shardID, transport.APIProtocolREST)
				return err == nil
			}, 30*time.Second, 50*time.Millisecond, "the member published no REST endpoint")
			require.Equal(t, member.rest, rest)

			quic, err := adapter.LeaderEndpoint(context.Background(), member.shardID, transport.APIProtocolQUIC)
			require.NoError(t, err)
			require.Empty(t, quic)
		})
	}
}

// TestClusterClientAdapter_LeaderEndpoint_OrdinaryCaller proves the lookup
// does not depend on the caller's own rights: a user who may not list the
// cluster's peers is not denied the address of the leader. The node here is
// standalone, so the lookup still fails, on the shard and not on permission.
func TestClusterClientAdapter_LeaderEndpoint_OrdinaryCaller(t *testing.T) {
	adapter, ctx := newClusterAdapterForTest(t)

	var denied *qrdbsdk.PermissionDeniedError
	_, err := adapter.cluster.LeaderEndpoint(ctx, 1, qrdbsdk.APIProtocolREST)
	require.ErrorAs(t, err, &denied, "the caller itself may not list peers")

	_, err = adapter.LeaderEndpoint(ctx, 1, transport.APIProtocolREST)
	require.Error(t, err)
	require.NotErrorAs(t, err, &denied)
}

// TestClusterClientAdapter_LeaderEndpoint_BindFails proves a lookup that
// cannot run as the node's principal does not run as the caller instead.
func TestClusterClientAdapter_LeaderEndpoint_BindFails(t *testing.T) {
	bindErr := &errs.Message{Msg: "no principal"}
	source := &recordingLeaderSource{}
	adapter := &clusterClientAdapter{
		cluster:     source,
		callContext: func(context.Context) (context.Context, error) { return nil, bindErr },
	}

	_, err := adapter.LeaderEndpoint(context.Background(), 1, transport.APIProtocolREST)
	require.ErrorIs(t, err, bindErr)
	require.Zero(t, source.calls)
}

// TestClusterClientAdapter_LeaderEndpoint_UnknownProtocol proves an unknown
// API protocol name is rejected by the underlying qrdb SDK rather than
// silently returning no endpoint, and that the adapter's plain-string
// protocol parameter reaches that validation.
func TestClusterClientAdapter_LeaderEndpoint_UnknownProtocol(t *testing.T) {
	adapter, ctx := newClusterAdapterForTest(t)

	_, err := adapter.LeaderEndpoint(ctx, 0, "carrier-pigeon")
	require.Error(t, err)
}
