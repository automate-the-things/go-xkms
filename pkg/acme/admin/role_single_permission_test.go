//go:build codec_json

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

package admin

import (
	"context"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// grantSetRBAC grants exactly the listed resource:action pairs to any caller,
// standing in for a qrdb role whose permission set is that list.
type grantSetRBAC struct {
	granted map[string]struct{}
}

func (g *grantSetRBAC) Authorize(_ context.Context, id *qrdbtransport.Identity, resource, action string) error {
	if id == nil {
		return errTestDenied
	}
	if _, ok := g.granted[resource+":"+action]; ok {
		return nil
	}
	return errTestDenied
}

func (g *grantSetRBAC) ListPermissions(_ context.Context, _ *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (g *grantSetRBAC) ListOwnPermissions(ctx context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return g.ListPermissions(ctx, nil)
}

func newGrantSetRouter(perms ...string) *mux.Router {
	client := &grantSetRBAC{granted: make(map[string]struct{}, len(perms))}
	for _, p := range perms {
		client.granted[p] = struct{}{}
	}
	gate := NewPermissionGate(auth.NewAuthorizer(client), discardLogger())
	router := mux.NewRouter()
	NewTenantHandlers(newAuthzMockTenantService(), discardLogger()).RegisterRoutes(router, nil, gate)
	return router
}

// TestRoleMutation_SinglePermissionSuffices pins that each role mutation
// checks only the permission go-qrdb's RBAC names for it: a caller holding
// roles:create alone may create a role, and roles:update alone may update one.
func TestRoleMutation_SinglePermissionSuffices(t *testing.T) {
	cases := []struct {
		name   string
		method string
		path   string
		grant  string
	}{
		{"create with roles:create only", http.MethodPost, "/api/v1/tenants/t1/roles", "roles:create"},
		{"update with roles:update only", http.MethodPut, "/api/v1/tenants/t1/roles/r1", "roles:update"},
		{"delete with roles:delete only", http.MethodDelete, "/api/v1/tenants/t1/roles/r1", "roles:delete"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			router := newGrantSetRouter(tc.grant)
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader("{}"))
			req.Header.Set("Content-Type", "application/json")
			user := &AuthenticatedUser{UserID: "test-subject", TenantID: "t1", Roles: []string{"custom"}}
			req = req.WithContext(withUser(req.Context(), user))

			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)

			require.NotEqual(t, http.StatusForbidden, rec.Code,
				"a caller holding only %s must not be forbidden", tc.grant)
			assert.NotEqual(t, http.StatusUnauthorized, rec.Code)
		})
	}
}
