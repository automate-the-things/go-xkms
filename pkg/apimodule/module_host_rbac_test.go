package apimodule

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// hostTargetRecorder stands in for the host's AuthMiddleware.
type hostTargetRecorder struct {
	err      error
	tenant   string
	perm     qrdbsdk.Permission
	identity *auth.Identity
}

func (r *hostTargetRecorder) AuthorizeTenantTarget(ctx context.Context, tenantID string, perm qrdbsdk.Permission) error {
	r.tenant, r.perm, r.identity = tenantID, perm, auth.GetIdentity(ctx)
	return r.err
}

func TestHostRBAC_DecidesThroughTargetOnTheSuppliedIdentity(t *testing.T) {
	rec := &hostTargetRecorder{}
	a := auth.NewAuthorizer(hostRBAC{RBACClient: nodeScopeRBAC{}, target: rec})
	supplied := &auth.Identity{
		Subject:          "svc",
		ScopePermissions: []string{string(qrdbsdk.PermissionUsersInvite)},
	}
	admin := &auth.Identity{Subject: "root", TenantID: qrdbsdk.SystemTenantID, Roles: []string{"admin"}}

	require.NoError(t, a.Authorize(auth.WithIdentity(context.Background(), admin), supplied, "users", "invite"))
	assert.Equal(t, qrdbsdk.SystemTenantID, rec.tenant)
	assert.Equal(t, qrdbsdk.PermissionUsersInvite, rec.perm)
	require.NotNil(t, rec.identity)
	assert.Equal(t, "svc", rec.identity.Subject)
	assert.Equal(t, supplied.ScopePermissions, rec.identity.ScopePermissions)

	rec.err = &qrdbsdk.PermissionDeniedError{Resource: "users", Action: "invite"}
	var denied *qrdbsdk.PermissionDeniedError
	assert.True(t, errors.As(a.Authorize(context.Background(), supplied, "users", "invite"), &denied))
}

func TestHostRBAC_ListOwnPermissions_NoHostClientFailsClosed(t *testing.T) {
	a := auth.NewAuthorizer(hostRBAC{target: &hostTargetRecorder{}})

	got, err := a.ListPermissions(context.Background(), &auth.Identity{Subject: "alice", TenantID: "acme"})
	assert.Nil(t, got)
	var listErr *auth.PermissionListError
	require.ErrorAs(t, err, &listErr)
	var scopeErr *auth.NotCallerScopedError
	require.ErrorAs(t, err, &scopeErr)

	own, err := hostRBAC{target: &hostTargetRecorder{}}.ListOwnPermissions(context.Background())
	assert.Nil(t, own)
	assert.ErrorIs(t, err, errNoHostRBACClient)
}

// hostPrincipalEndpoints is a network transport's RBAC surface: its
// own-permissions endpoint answers for the connection's principal, the
// host's service account, whoever the request context names.
type hostPrincipalEndpoints struct{ ownCalls int }

func (e *hostPrincipalEndpoints) ResolvePermissions(context.Context, *qrdbtransport.ResolvePermissionsRequest) (*qrdbtransport.ResolvePermissionsResponse, error) {
	return nil, errNoHostRBACClient
}

func (e *hostPrincipalEndpoints) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	e.ownCalls++
	return []qrdbtransport.PermissionInfo{{Name: "tenants:create:cross", Scope: qrdbtransport.PermissionScopeCross}}, nil
}

func (e *hostPrincipalEndpoints) EvaluateAuthorization(context.Context, *qrdbtransport.AuthorizeRequest) (*qrdbtransport.AuthorizeDecision, error) {
	return nil, errNoHostRBACClient
}

// TestHostRBAC_ListsOnlyThroughCallerScopedClient proves a host that hands
// the module a dialed qrdb client gets /auth/me refused with auth's typed
// error rather than every caller shown the host principal's permissions,
// while the host's embedded node client lists the caller's own grants.
func TestHostRBAC_ListsOnlyThroughCallerScopedClient(t *testing.T) {
	ctx := context.Background()
	ep := &hostPrincipalEndpoints{}
	remote := auth.NewAuthorizer(hostRBAC{RBACClient: qrdbtransport.NewRemoteRBACClient(ep), target: &hostTargetRecorder{}})
	caller := &auth.Identity{Subject: "alice", TenantID: "acme"}

	got, err := remote.ListPermissions(ctx, caller)
	assert.Nil(t, got)
	var scopeErr *auth.NotCallerScopedError
	require.ErrorAs(t, err, &scopeErr)
	assert.Zero(t, ep.ownCalls)

	n, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	require.NoError(t, n.ProvisionTenant("acme"))
	userRole, err := n.RoleID("acme", qrdbsdk.RoleNameUser)
	require.NoError(t, err)
	caller.Roles = []string{userRole}
	embedded := auth.NewAuthorizer(hostRBAC{RBACClient: n.Client().RBAC(), target: &hostTargetRecorder{}})
	got, err = embedded.ListPermissions(ctx, caller)
	require.NoError(t, err)
	assert.Contains(t, got, "keys:sign")
	assert.NotContains(t, got, "tenants:create:cross")
}
