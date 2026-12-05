//go:build codec_json

package admin

import (
	"bytes"
	"context"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/gorilla/mux"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	db "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
)

// postTenantRole drives the published create-role route for tenantID as the
// caller ctx carries and returns the recorded response.
func postTenantRole(t *testing.T, svc TenantService, ctx context.Context, tenantID string, req db.CreateRoleRequest) *httptest.ResponseRecorder {
	t.Helper()
	body, err := json.Marshal(req)
	require.NoError(t, err)
	r := httptest.NewRequest(http.MethodPost, "/api/v1/tenants/"+tenantID+"/roles", bytes.NewReader(body)).WithContext(ctx)
	r = mux.SetURLVars(r, map[string]string{"id": tenantID})
	w := httptest.NewRecorder()
	NewTenantHandlers(svc, slog.Default()).CreateTenantRole(w, r)
	return w
}

// requireNoRoleNamed asserts tenantID holds no role called name.
func requireNoRoleNamed(t *testing.T, svc *TenantAwareAdminService, tenantID, name string) {
	t.Helper()
	roles, err := svc.ListTenantRoles(callerCtx(tenantID), tenantID, &db.ListRolesRequest{})
	require.NoError(t, err)
	for _, r := range roles.Roles {
		assert.NotEqual(t, name, r.Name, "the target tenant gained the refused role")
	}
}

// A system-tenant caller denied the grant in its own tenant gets 403, not a
// server failure.
// A system-tenant caller holding the grant in its own tenant still writes the
// role as itself: qrdb decides the grant in the target tenant, where the
// caller's system-tenant roles do not resolve, so the route refuses it.
// go-qrdb v0.58.5 refuses with role.GrantExceedsHolderError, which
// go-qrdb/sdk/go does not re-export, so the status is not pinned here.
func TestCreateTenantRoleRoute_PlatformGrantDecidedInTargetTenant(t *testing.T) {
	f := newBindingFixture(t)

	w := postTenantRole(t, f.svc, platformCtx(), boundTenantB, db.CreateRoleRequest{Name: "platform-made", Permissions: []string{"acme_orders:read"}})
	assert.NotEqual(t, http.StatusCreated, w.Code, w.Body.String())
	assert.Contains(t, w.Body.String(), `"status"`, "the refusal is a problem document")
	requireNoRoleNamed(t, f.svc, boundTenantB, "platform-made")
}

func TestCreateTenantRoleRoute_DeniedGrantIsForbidden(t *testing.T) {
	f := newBindingFixture(t)
	ctx := withUser(context.Background(), &AuthenticatedUser{
		UserID:   "operator@" + qrdbsdk.SystemTenantID,
		Username: "operator@" + qrdbsdk.SystemTenantID,
		TenantID: qrdbsdk.SystemTenantID,
	})

	w := postTenantRole(t, f.svc, ctx, boundTenantB, db.CreateRoleRequest{Name: "over-grant", Permissions: []string{"acme_orders:read"}})
	assert.Equal(t, http.StatusForbidden, w.Code, w.Body.String())
	requireNoRoleNamed(t, f.svc, boundTenantB, "over-grant")
}
