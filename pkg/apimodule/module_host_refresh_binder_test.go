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

package apimodule

import (
	"bytes"
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/api/rest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// refreshThroughModule builds a module host over an embedded node with no
// service context, mints a session for a system-tenant user on the host's
// signing key and refresh store, and posts its refresh to the module's
// self-built REST surface. It returns the response status.
func refreshThroughModule(t *testing.T, opts ...Option) int {
	t.Helper()
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Auth.Enabled = qrdbsdk.BoolPtr(false)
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

	sys := qrdbsdk.ContextWithTenant(context.Background(), qrdbsdk.SystemTenantID)
	_, err = node.Client().Users().CreateUser(sys, &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: qrdbsdk.SystemTenantID,
	})
	require.NoError(t, err)

	keys := xkmsmocks.NewMockKeyStore()
	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"test": keys},
		DefaultBackend: "test",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)

	m, err := NewModule(func() *xkms.XKMSService { return svc },
		append([]Option{WithQRDBClient(node.Client)}, opts...)...)
	require.NoError(t, err)
	srv, err := m.restServer()
	require.NoError(t, err)
	require.NotNil(t, srv)

	// The same backend, key and refresh store the host's issuer uses.
	issuer, err := rest.BuildTokenIssuer(context.Background(), rest.TokenIssuerParams{
		Backend:     keys,
		BackendName: "test",
		QRDBClient:  node.Client(),
	})
	require.NoError(t, err)
	pair, err := issuer.Mint(context.Background(), &auth.Identity{
		Subject:  "alice",
		TenantID: qrdbsdk.SystemTenantID,
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUsername},
	})
	require.NoError(t, err)

	body, err := json.Marshal(map[string]string{"refresh_token": pair.RefreshToken})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	w := httptest.NewRecorder()
	srv.Handler().ServeHTTP(w, req)
	return w.Code
}

// TestModule_UserCallContextBindsRefresh pins that a module host keeping its
// storage on the request context sets the refresh-only binder through
// WithUserCallContext: refresh runs it for the token's tenant and succeeds.
func TestModule_UserCallContextBindsRefresh(t *testing.T) {
	var tenants []string
	code := refreshThroughModule(t, WithUserCallContext(func(ctx context.Context, tenantID string) (context.Context, error) {
		tenants = append(tenants, tenantID)
		return qrdbsdk.ContextWithTenant(ctx, tenantID), nil
	}))
	require.Equal(t, http.StatusOK, code)
	require.Equal(t, []string{qrdbsdk.SystemTenantID}, tenants)
}

// TestModule_NoBinderRefusesRefresh is the control: without either binder
// the module host refuses the refresh.
func TestModule_NoBinderRefusesRefresh(t *testing.T) {
	require.NotEqual(t, http.StatusOK, refreshThroughModule(t))
}
