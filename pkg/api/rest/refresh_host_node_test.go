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

package rest

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbnode "github.com/jeremyhahn/go-qrdb/sdk/go/node"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/embeddednode/serviceprincipal"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
	xkmsmocks "github.com/jeremyhahn/go-xkms/pkg/xkms/mocks"
)

// otherTenant is the tenant a refresh request names; the token's tenant is
// the system tenant.
const otherTenant = "other"

// authNodeHost is a REST host over a go-qrdb node with authentication on:
// a context without an identity cannot read a user, so only a binder's
// context makes the refresh re-check succeed.
type authNodeHost struct {
	node *qrdbnode.Node
	srv  *Server
}

// newAuthNodeHost starts the node, creates the system tenant's user alice,
// and builds a host with hc's binders over it.
func newAuthNodeHost(t *testing.T, hc HostConfig) *authNodeHost {
	t.Helper()
	cfg := qrdbsdk.DefaultDaemonConfig()
	cfg.Auth.Enabled = qrdbsdk.BoolPtr(true)
	cfg.Auth.DefaultTenant = qrdbsdk.SystemTenantID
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

	svcCtx, err := node.ServiceContext(qrdbsdk.ContextWithTenant(context.Background(), qrdbsdk.SystemTenantID))
	require.NoError(t, err)
	_, err = node.Client().Users().CreateUser(svcCtx, &qrdbtransport.CreateUserRequest{
		Username: "alice", Email: "alice@example.com", TenantID: qrdbsdk.SystemTenantID,
	})
	require.NoError(t, err)

	// The context counts: without an identity the node refuses the read.
	_, err = node.Client().Users().GetUserByUsername(qrdbsdk.ContextWithTenant(context.Background(), qrdbsdk.SystemTenantID), qrdbsdk.SystemTenantID, "alice")
	require.Error(t, err, "auth is on: a context without an identity reads no user")

	xkms.Reset()
	t.Cleanup(xkms.Reset)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		Backends:       map[string]xkms.Backend{"test": xkmsmocks.NewMockKeyStore()},
		DefaultBackend: "test",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)
	hc.XKMSService = svc
	hc.QRDBClient = node.Client()
	srv, err := NewHostServer(context.Background(), &hc)
	require.NoError(t, err)
	require.NotNil(t, srv.tokenIssuer)
	return &authNodeHost{node: node, srv: srv}
}

// mint mints alice a system-tenant pair; ctx carries the records' write
// when the host binds no store context.
func (h *authNodeHost) mint(t *testing.T, ctx context.Context) string {
	t.Helper()
	pair, err := h.srv.tokenIssuer.Mint(ctx, &auth.Identity{
		Subject:  "alice",
		TenantID: qrdbsdk.SystemTenantID,
		Metadata: map[string]string{auth.SubjectKindMetadataKey: auth.SubjectKindUsername},
	})
	require.NoError(t, err)
	return pair.RefreshToken
}

// post posts a refresh to the host's handler, naming otherTenant in
// X-Tenant-Id, and returns the status.
func (h *authNodeHost) post(t *testing.T, refreshToken string) int {
	t.Helper()
	body, err := json.Marshal(map[string]string{"refresh_token": refreshToken})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/api/v1/auth/refresh", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("X-Tenant-Id", otherTenant)
	w := httptest.NewRecorder()
	h.srv.Handler().ServeHTTP(w, req)
	return w.Code
}

// tenantLog records the tenant on each context a binder was handed.
type tenantLog struct {
	mu      sync.Mutex
	tenants []string
}

func (l *tenantLog) add(ctx context.Context) {
	tenant, _ := qrdbsdk.TenantFromContext(ctx)
	l.mu.Lock()
	l.tenants = append(l.tenants, tenant)
	l.mu.Unlock()
}

func (l *tenantLog) get() []string {
	l.mu.Lock()
	defer l.mu.Unlock()
	return append([]string(nil), l.tenants...)
}

// otherCaller is a refresh caller's context naming otherTenant.
func otherCaller() context.Context {
	return qrdbsdk.ContextWithTenant(context.Background(), otherTenant)
}

// TestHostRefresh_ServiceContextOnly pins (a): a host with only
// ServiceCallContext refreshes through the handler and the issuer while the
// request names another tenant than the token's; the re-check runs on the
// service context in the token's tenant.
func TestHostRefresh_ServiceContextOnly(t *testing.T) {
	var log tenantLog
	var node *qrdbnode.Node
	h := newAuthNodeHost(t, HostConfig{ServiceCallContext: func(ctx context.Context) (context.Context, error) {
		log.add(ctx)
		return node.ServiceContext(ctx)
	}})
	node = h.node

	require.Equal(t, http.StatusOK, h.post(t, h.mint(t, context.Background())))
	_, err := h.srv.tokenIssuer.Refresh(otherCaller(), h.mint(t, context.Background()))
	require.NoError(t, err)
	require.Contains(t, log.get(), qrdbsdk.SystemTenantID, "the re-check binds the token's tenant")
	require.NotContains(t, log.get(), otherTenant, "never the request's tenant")
}

// TestHostRefresh_BothBinders pins (b): with UserCallContext and
// ServiceCallContext set, the user binder does the user lookup (its error is
// the refresh's) and the service binder the refresh records.
func TestHostRefresh_BothBinders(t *testing.T) {
	var users, records tenantLog
	var node *qrdbnode.Node
	var userErr error
	h := newAuthNodeHost(t, HostConfig{
		ServiceCallContext: func(ctx context.Context) (context.Context, error) {
			records.add(ctx)
			return node.ServiceContext(ctx)
		},
		UserCallContext: func(ctx context.Context, tenantID string) (context.Context, error) {
			ctx = qrdbsdk.ContextWithTenant(ctx, tenantID)
			users.add(ctx)
			if userErr != nil {
				return nil, userErr
			}
			return node.ServiceContext(ctx)
		},
	})
	node = h.node

	require.Equal(t, http.StatusOK, h.post(t, h.mint(t, context.Background())))
	_, err := h.srv.tokenIssuer.Refresh(otherCaller(), h.mint(t, context.Background()))
	require.NoError(t, err)
	require.Equal(t, []string{qrdbsdk.SystemTenantID, qrdbsdk.SystemTenantID}, users.get(), "one user lookup per refresh, in the token's tenant")
	require.NotEmpty(t, records.get(), "the refresh records run on the service binder")

	userErr = errors.New("user binder refused")
	_, err = h.srv.tokenIssuer.Refresh(otherCaller(), h.mint(t, context.Background()))
	require.ErrorIs(t, err, userErr, "the user lookup runs on the user binder")
}

// TestHostRefresh_NoBinderRefusedOnNode pins (c): a host with no binder
// refuses refresh through the handler and the issuer, even when the caller's
// context is authenticated: the re-check never falls back to it.
func TestHostRefresh_NoBinderRefusedOnNode(t *testing.T) {
	h := newAuthNodeHost(t, HostConfig{})
	svcCtx, err := h.node.ServiceContext(qrdbsdk.ContextWithTenant(context.Background(), qrdbsdk.SystemTenantID))
	require.NoError(t, err)

	require.Equal(t, http.StatusUnauthorized, h.post(t, h.mint(t, svcCtx)))
	_, err = h.srv.tokenIssuer.Refresh(svcCtx, h.mint(t, svcCtx))
	require.ErrorIs(t, err, ErrRefreshUserBinderRequired)
}
