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
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// endorsePermission is the endorse permission the approve route gates on.
const endorsePermission = qrdbsdk.Permission("acme_endorsements:approve")

// init registers the endorse permission the way the xkms module does at boot
// (pkg/apimodule RegisterRoleGrants: endorsementPermissions, ScopeSelf, the
// Admin grant), so qrdbRoleRBAC, which resolves the built-in roles, sees Admin
// holding it. pkg/apimodule's own tests prove the module registers it so.
func init() {
	qrdbsdk.RegisterPermissions(endorsePermission)
	qrdbsdk.RegisterPermissionScope(qrdbsdk.PermissionScopeSelf, endorsePermission)
	qrdbsdk.RegisterPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, endorsePermission)
}

// grantRBAC is an RBAC client that admits exactly the permissions in grants,
// whatever the identity's roles: a custom go-qrdb role holding that set.
type grantRBAC struct {
	grants map[string]bool
}

func (g *grantRBAC) Authorize(_ context.Context, id *qrdbtransport.Identity, resource, action string) error {
	if id == nil || !g.grants[resource+":"+action] {
		return errTestDenied
	}
	return nil
}

func (g *grantRBAC) ListPermissions(context.Context, *qrdbtransport.Identity) ([]qrdbtransport.PermissionInfo, error) {
	return nil, nil
}

func (g *grantRBAC) ListOwnPermissions(ctx context.Context) ([]qrdbtransport.PermissionInfo, error) {
	return g.ListPermissions(ctx, nil)
}

// approveThroughGate posts an endorsement approval for tenant t1, as a caller
// of t1 whose role holds exactly grants, through the routes a standalone host
// registers behind the permission gate.
func approveThroughGate(t *testing.T, grants ...string) *httptest.ResponseRecorder {
	t.Helper()
	held := map[string]bool{}
	for _, g := range grants {
		held[g] = true
	}
	gate := NewPermissionGate(auth.NewAuthorizer(&grantRBAC{grants: held}), discardLogger())
	router := mux.NewRouter()
	NewTenantHandlers(newAuthzMockTenantService(), discardLogger()).RegisterRoutes(router, nil, gate)

	req := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/t1/endorsements", strings.NewReader("{}"))
	req.Header.Set("Content-Type", "application/json")
	user := &AuthenticatedUser{UserID: "admin-1", TenantID: "t1", Roles: []string{"endorser"}}
	req = req.WithContext(withUser(req.Context(), user))

	rec := httptest.NewRecorder()
	router.ServeHTTP(rec, req)
	return rec
}

// TestApproveTenantEndorsement_NeedsTheEndorsePermission proves who may
// endorse is the endorse permission (#2616): a caller holding the account
// binding grant acme_eab:create, which gated the route before, is refused,
// and a caller holding only acme_endorsements:approve passes the gate (this
// host has no approval store, so the handler then answers 501).
func TestApproveTenantEndorsement_NeedsTheEndorsePermission(t *testing.T) {
	refused := approveThroughGate(t, "acme_eab:create", "acme_eab:list")
	assert.Equal(t, http.StatusForbidden, refused.Code, refused.Body.String())

	none := approveThroughGate(t)
	assert.Equal(t, http.StatusForbidden, none.Code, none.Body.String())

	allowed := approveThroughGate(t, string(endorsePermission))
	assert.Equal(t, http.StatusNotImplemented, allowed.Code, allowed.Body.String())
}
