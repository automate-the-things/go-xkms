// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package apimodule

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/require"

	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestModule_HostStores_KeyUseAuditReachesHostSink proves the module's
// composition root routes key-use events to the host node's audit sink.
// newKeyUseHostNode starts a standalone host node whose audit plane is
// auditSink and whose service context the module binds its datastore to, so
// the host's storage, and the key-policy store over it, open.
func newKeyUseHostNode(t *testing.T, auditSink qrdbsdk.NodeAuditLogger) *qrdbnode.Node {
	t.Helper()
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Auth.Enabled = qrdbsdk.BoolPtr(true)
	cfg.Raft.DataDir = t.TempDir()
	cfg.Databases = []qrdbsdk.DaemonDatabaseConfig{{Name: "default", Backend: "memory"}}
	cfg.Protocols.REST = false
	cfg.Protocols.GRPC = false
	cfg.Protocols.QUIC = false
	cfg.Protocols.Unix = false
	cfg.Protocols.MCP = false
	cfg.Seal.Enabled = false
	node, err := qrdbnode.NewStandaloneNode(context.Background(), cfg,
		[]qrdbserver.ServerOption{qrdbserver.WithAuditLogger(auditSink)}, serviceprincipal.Option())
	require.NoError(t, err)
	t.Cleanup(func() { require.NoError(t, node.Close()) })
	return node
}

// keyUseFailingSink fails every key-use event and records the rest, so the
// node's own fail-closed audit of its storage calls still succeeds.
type keyUseFailingSink struct {
	qrdbsdk.NodeAuditLogger
	err error
}

func (s keyUseFailingSink) Emit(ctx context.Context, ev qrdbsdk.NodeAuditEvent) error {
	if ev.Action == xkms.KeyUseAuditAction {
		return s.err
	}
	return s.NodeAuditLogger.Emit(ctx, ev)
}

func TestModule_HostStores_KeyUseAuditReachesHostSink(t *testing.T) {
	sink := qrdbsdk.NewAuditRingBuffer(64)
	node := newKeyUseHostNode(t, sink)
	svc := hostdeps.NewService(t)
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client), WithServiceContext(node.ServiceContext))
	require.NoError(t, err)
	require.NotNil(t, m.hostStores(svc).KeyUseAudit)

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: hostdeps.BackendName, KeyID: "signer", KeyType: "signing", Algorithm: "ecdsa", TenantID: "acme",
	})
	require.NoError(t, err)
	_, err = svc.Sign(ctx, &transport.SignRequest{Backend: hostdeps.BackendName, KeyID: "signer", Data: []byte("data"), TenantID: "acme"})
	require.NoError(t, err)

	page, err := sink.Query(ctx, qrdbsdk.NodeAuditFilter{Action: xkms.KeyUseAuditAction})
	require.NoError(t, err)
	require.Len(t, page.Events, 1, "one event for the one key use")
	ev := page.Events[0]
	require.Equal(t, "alice", ev.Actor)
	require.Equal(t, "acme", ev.TenantID)
	require.Equal(t, "allow", ev.Outcome)
	require.Equal(t, "acme", ev.Attributes["tenant"])
	require.Equal(t, "1", ev.Attributes["version"])
	require.Equal(t, "sign", ev.Attributes["operation"])
}

// TestModule_MCPFirstKeyUseReachesHostSink proves a module whose first
// request arrives over MCP has composed the host's key-use sink before the
// key use runs: the event lands in the host node's audit log.
func TestModule_MCPFirstKeyUseReachesHostSink(t *testing.T) {
	sink := qrdbsdk.NewAuditRingBuffer(64)
	node := newKeyUseHostNode(t, sink)
	svc := hostdeps.NewService(t)
	mcpSrv, err := xkmsmcp.NewServer(&xkmsmcp.Config{XKMSService: svc, Authenticator: auth.NewNoOpAuthenticator()})
	require.NoError(t, err)
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client), WithServiceContext(node.ServiceContext),
		WithMCPServer(func() *xkmsmcp.Server { return mcpSrv }))
	require.NoError(t, err)

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: hostdeps.BackendName, KeyID: "signer", KeyType: "signing", Algorithm: "ecdsa", TenantID: "acme",
	})
	require.NoError(t, err)

	handler := m.mcpToolHandler(xkmsmcp.MethodSpec{Method: "xkms.sign", Tool: "xkms_sign"})
	res, err := handler(ctx, toolCallRequest(`{"key_id":"signer","backend":"`+hostdeps.BackendName+`","data":"ZGF0YQ=="}`))
	require.NoError(t, err)
	require.False(t, res.IsError, "the MCP-first key use must succeed: %+v", res.Content)

	page, err := sink.Query(ctx, qrdbsdk.NodeAuditFilter{Action: xkms.KeyUseAuditAction})
	require.NoError(t, err)
	require.Len(t, page.Events, 1, "one event for the one key use")
	require.Equal(t, "alice", page.Events[0].Actor)
}

// TestModule_HostStores_KeyUseAuditFailureReachesCaller pins that a host
// sink that cannot record the decision fails the key use routed through the
// composed module: the caller gets the error and no signature.
func TestModule_HostStores_KeyUseAuditFailureReachesCaller(t *testing.T) {
	node := newKeyUseHostNode(t, keyUseFailingSink{
		NodeAuditLogger: qrdbsdk.NewAuditRingBuffer(64), err: errors.New("audit store down"),
	})
	svc := hostdeps.NewService(t)
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client), WithServiceContext(node.ServiceContext))
	require.NoError(t, err)
	require.NotNil(t, m.hostStores(svc).KeyUseAudit)

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: hostdeps.BackendName, KeyID: "signer", KeyType: "signing", Algorithm: "ecdsa", TenantID: "acme",
	})
	require.NoError(t, err)
	resp, err := svc.Sign(ctx, &transport.SignRequest{Backend: hostdeps.BackendName, KeyID: "signer", Data: []byte("data"), TenantID: "acme"})
	require.Error(t, err, "a sink failure reaches the caller")
	require.Nil(t, resp, "no signature without an audit record")
}

// TestModule_HostStores_PolicyStoreFailureKeepsKeyUseUnavailable pins that a
// host datastore that fails to open leaves key use unavailable: no key-use
// sink is live while the key-policy store it gates on is missing, so a use is
// refused instead of admitted unchecked.
func TestModule_HostStores_PolicyStoreFailureKeepsKeyUseUnavailable(t *testing.T) {
	sink := qrdbsdk.NewAuditRingBuffer(64)
	node, err := testutil.NewFirstBootNode(t, qrdbserver.WithAuditLogger(sink))
	require.NoError(t, err)
	svc := hostdeps.NewService(t)
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client))
	require.NoError(t, err)

	ctx := auth.WithIdentity(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	_, err = svc.GenerateKey(ctx, &transport.GenerateKeyRequest{
		Backend: hostdeps.BackendName, KeyID: "signer", KeyType: "signing", Algorithm: "ecdsa", TenantID: "acme",
	})
	require.NoError(t, err)

	open := hostStorageOpen
	hostStorageOpen = func(*Module, *qrdbsdk.Client, []string) (compose.StorageFactory, *qrdbsdk.DAOFactory, error) {
		return nil, nil, errors.New("datastore down")
	}
	t.Cleanup(func() { hostStorageOpen = open })

	st := m.hostStores(svc)
	require.Nil(t, st.KeyPolicies)
	require.Nil(t, st.KeyUseAudit, "no key-use sink without the policy store")

	resp, err := svc.Sign(ctx, &transport.SignRequest{Backend: hostdeps.BackendName, KeyID: "signer", Data: []byte("data"), TenantID: "acme"})
	require.ErrorIs(t, err, xkms.ErrKeyUseAuditNotConfigured, "key use stays unavailable")
	require.Nil(t, resp)

	page, err := sink.Query(ctx, qrdbsdk.NodeAuditFilter{Action: xkms.KeyUseAuditAction})
	require.NoError(t, err)
	require.Empty(t, page.Events, "no use was admitted")
}
