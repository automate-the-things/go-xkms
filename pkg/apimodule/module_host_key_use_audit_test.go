// Copyright (c) 2026 Jeremy Hahn
// SPDX-License-Identifier: AGPL-3.0-only

package apimodule

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	"github.com/stretchr/testify/require"

	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/compose"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/hostdeps"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestModule_HostStores_KeyUseAuditReachesHostSink proves the module's
// composition root routes key-use events to the host node's audit sink.
func TestModule_HostStores_KeyUseAuditReachesHostSink(t *testing.T) {
	sink := qrdbsdk.NewAuditRingBuffer(64)
	node, err := testutil.NewFirstBootNode(t, qrdbserver.WithAuditLogger(sink))
	require.NoError(t, err)
	svc := hostdeps.NewService(t)
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client))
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
	node, err := testutil.NewFirstBootNode(t, qrdbserver.WithAuditLogger(sink))
	require.NoError(t, err)
	svc := hostdeps.NewService(t)
	mcpSrv, err := xkmsmcp.NewServer(&xkmsmcp.Config{XKMSService: svc, Authenticator: auth.NewNoOpAuthenticator()})
	require.NoError(t, err)
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client),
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
	node, err := testutil.NewFirstBootNode(t,
		qrdbserver.WithAuditLogger(&audittest.Failing{Err: errors.New("audit store down")}))
	require.NoError(t, err)
	svc := hostdeps.NewService(t)
	m, err := NewModule(func() *xkms.XKMSService { return svc },
		WithQRDBClient(node.Client))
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
