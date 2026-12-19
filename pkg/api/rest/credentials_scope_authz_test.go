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

package rest

import (
	"context"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/metadata"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	credentialspkg "github.com/jeremyhahn/go-xkms/pkg/server/credentials"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// fixedIdentityAuthenticator authenticates every request as one identity.
type fixedIdentityAuthenticator struct{ id auth.Identity }

func (a fixedIdentityAuthenticator) Name() string { return "fixed-identity-test" }

func (a fixedIdentityAuthenticator) AuthenticateHTTP(*http.Request) (*auth.Identity, error) {
	id := a.id
	return &id, nil
}

func (a fixedIdentityAuthenticator) AuthenticateGRPC(context.Context, metadata.MD) (*auth.Identity, error) {
	id := a.id
	return &id, nil
}

// TestCredentialPermissions_DeclaredSelfScoped pins the tenancy scope the
// pinned go-qrdb declares for the credentials pairs (#3387, #3438): ScopeSelf,
// not ScopeCross, so the permission gate does not refuse a tenant-scoped
// identity whose role holds the pair. docs/rbac/architecture.md lists them in
// the ScopeSelf row on this result.
func TestCredentialPermissions_DeclaredSelfScoped(t *testing.T) {
	resolver, err := testutil.NewPermissionScopeResolver()
	require.NoError(t, err)

	for _, p := range []qrdbsdk.Permission{"credentials:strategy", "credentials:submit"} {
		got, err := resolver.Scope(context.Background(), p)
		require.NoError(t, err, p)
		assert.Equal(t, qrdbsdk.PermissionScopeSelf, got, p)
	}
}

// TestCredentialRoutes_WireAnswersWithPinnedAuthorizer drives the three
// credentials routes through the permission gate of a first-boot go-qrdb node
// -- the production decision point, not a recording client -- for a tenant
// Admin, a tenant User and a system-tenant Admin, and pins the wire answers
// docs/backend-credentials/api.md and docs/rbac/api.md state (#3387, #3438):
// the tenant Admin holds both pairs and passes the gate; Submit, List and
// Strategy then refuse it as not found, the strategy being platform-global
// state; a role without the pair
// is refused at the gate; the system-tenant Admin is served by all three.
func TestCredentialRoutes_WireAnswersWithPinnedAuthorizer(t *testing.T) {
	const tenantID = "tenant-a"
	n, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	require.NoError(t, n.ProvisionTenant(tenantID))

	roleID := func(tenant, name string) string {
		id, err := n.RoleID(tenant, name)
		require.NoError(t, err)
		return id
	}
	tenantAdmin := auth.Identity{Subject: "tenant-admin", TenantID: tenantID, Roles: []string{roleID(tenantID, qrdbsdk.RoleNameAdmin)}}
	tenantUser := auth.Identity{Subject: "tenant-user", TenantID: tenantID, Roles: []string{roleID(tenantID, qrdbsdk.RoleNameUser)}}
	systemAdmin := auth.Identity{Subject: "so", TenantID: qrdbsdk.SystemTenantID, Roles: []string{roleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)}}

	const submitBody = `{"name":"pkcs11-user-pin","value":"MTIzNA=="}`
	type call struct {
		method, path, body string
		wantCode           int
		wantBody           string
	}
	cases := []struct {
		name     string
		identity auth.Identity
		calls    []call
	}{
		{"tenant admin", tenantAdmin, []call{
			{http.MethodPost, "/api/v1/credentials/submit", submitBody, http.StatusNotFound, ""},
			{http.MethodGet, "/api/v1/credentials", "", http.StatusNotFound, ""},
			{http.MethodGet, "/api/v1/credentials/strategy", "", http.StatusNotFound, ""},
		}},
		{"tenant user", tenantUser, []call{
			{http.MethodPost, "/api/v1/credentials/submit", submitBody, http.StatusForbidden, ""},
			{http.MethodGet, "/api/v1/credentials", "", http.StatusForbidden, ""},
			{http.MethodGet, "/api/v1/credentials/strategy", "", http.StatusForbidden, ""},
		}},
		{"system admin", systemAdmin, []call{
			{http.MethodPost, "/api/v1/credentials/submit", submitBody, http.StatusOK, `"accepted"`},
			{http.MethodGet, "/api/v1/credentials", "", http.StatusOK, `"pkcs11-user-pin"`},
			{http.MethodGet, "/api/v1/credentials/strategy", "", http.StatusOK, `"strategy":"manual"`},
		}},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newGatedRouteServer(t, n.Client().RBAC(), fixedIdentityAuthenticator{id: tc.identity}, &mockTCGCAServicer{}, tenantID)
			credSvc, err := credentialspkg.New(&credentialspkg.Config{Strategy: credentialspkg.StrategyManual}, nil, nil, slog.New(slog.DiscardHandler))
			require.NoError(t, err)
			svc, err := xkms.Get()
			require.NoError(t, err)
			svc.SetCredentialService(credSvc)

			for _, c := range tc.calls {
				req := httptest.NewRequest(c.method, c.path, strings.NewReader(c.body))
				w := httptest.NewRecorder()
				server.server.Handler.ServeHTTP(w, req)
				assert.Equal(t, c.wantCode, w.Code, "%s %s: %s", c.method, c.path, w.Body.String())
				if c.wantBody != "" {
					assert.Contains(t, w.Body.String(), c.wantBody, "%s %s", c.method, c.path)
				}
			}
		})
	}
}


// TestCredentialStrategy_TenantRefusedWhenUnwired: with no credential service
// wired, the strategy route still refuses a tenant Admin as not found -- the
// tenant refusal precedes the configuration check, so a tenant cannot learn
// whether the platform has a credential service -- while the system-tenant
// Admin is told the service is unavailable (#3387).
func TestCredentialStrategy_TenantRefusedWhenUnwired(t *testing.T) {
	const tenantID = "tenant-a"
	n, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	require.NoError(t, n.ProvisionTenant(tenantID))

	roleID := func(tenant, name string) string {
		id, err := n.RoleID(tenant, name)
		require.NoError(t, err)
		return id
	}
	cases := []struct {
		name     string
		identity auth.Identity
		wantCode int
	}{
		{"tenant admin", auth.Identity{Subject: "tenant-admin", TenantID: tenantID, Roles: []string{roleID(tenantID, qrdbsdk.RoleNameAdmin)}}, http.StatusNotFound},
		{"system admin", auth.Identity{Subject: "so", TenantID: qrdbsdk.SystemTenantID, Roles: []string{roleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)}}, http.StatusServiceUnavailable},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			server := newGatedRouteServer(t, n.Client().RBAC(), fixedIdentityAuthenticator{id: tc.identity}, &mockTCGCAServicer{}, tenantID)
			svc, err := xkms.Get()
			require.NoError(t, err)
			svc.SetCredentialService(nil)

			req := httptest.NewRequest(http.MethodGet, "/api/v1/credentials/strategy", nil)
			w := httptest.NewRecorder()
			server.server.Handler.ServeHTTP(w, req)
			assert.Equal(t, tc.wantCode, w.Code, w.Body.String())
			assert.NotContains(t, w.Body.String(), `"strategy"`)
		})
	}
}
