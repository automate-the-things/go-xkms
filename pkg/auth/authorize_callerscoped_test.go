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

package auth

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/testutil"
)

// errRemoteEndpointUnused is what serviceAccountEndpoints answers for the
// endpoints these tests never reach.
var errRemoteEndpointUnused = errors.New("remote endpoint not used by this test")

// serviceAccountPermissions is what the daemon's service account holds.
var serviceAccountPermissions = []qrdbtransport.PermissionInfo{
	{Name: "tenants:create:cross", Scope: qrdbtransport.PermissionScopeCross},
	{Name: "roles:assign", Scope: qrdbtransport.PermissionScopeSelf},
}

// serviceAccountEndpoints is a network transport's RBAC surface. Its
// own-permissions endpoint answers for the connection's authenticated
// principal, the daemon's service account, whatever identity the request
// context carries: go-qrdb's remote RBAC client calls GET /permissions/own.
type serviceAccountEndpoints struct {
	ownCalls int
}

func (e *serviceAccountEndpoints) ResolvePermissions(context.Context, *qrdbtransport.ResolvePermissionsRequest) (*qrdbtransport.ResolvePermissionsResponse, error) {
	return nil, errRemoteEndpointUnused
}

func (e *serviceAccountEndpoints) ListOwnPermissions(context.Context) ([]qrdbtransport.PermissionInfo, error) {
	e.ownCalls++
	return serviceAccountPermissions, nil
}

func (e *serviceAccountEndpoints) EvaluateAuthorization(context.Context, *qrdbtransport.AuthorizeRequest) (*qrdbtransport.AuthorizeDecision, error) {
	return nil, errRemoteEndpointUnused
}

// declaringRBAC wraps an RBAC client the way pkg/server's nodeRBAC and
// apimodule's hostRBAC do, declaring the wrapped client's listing.
type declaringRBAC struct {
	qrdbtransport.RBACClient
}

func (w declaringRBAC) CallerScopedListing() bool {
	return IsCallerScoped(w.RBACClient)
}

// silentRBAC wraps an RBAC client without declaring anything.
type silentRBAC struct {
	qrdbtransport.RBACClient
}

// TestAuthorizer_ListPermissions_RemoteClientRefused pins finding 2 of the
// #2727 review: a network transport's RBAC client answers ListOwnPermissions
// for its connection's principal, so ListPermissions refuses it with a typed
// error instead of showing the caller the service account's permissions.
func TestAuthorizer_ListPermissions_RemoteClientRefused(t *testing.T) {
	ep := &serviceAccountEndpoints{}
	remote := qrdbtransport.NewRemoteRBACClient(ep)
	alice := &Identity{Subject: "alice", TenantID: "acme"}

	// The remote client's own principal differs from the caller: bound to
	// alice, it still lists the service account's permissions.
	own, err := remote.ListOwnPermissions(WithIdentity(context.Background(), alice))
	require.NoError(t, err)
	require.Equal(t, serviceAccountPermissions, own)
	ep.ownCalls = 0

	for name, client := range map[string]qrdbtransport.RBACClient{
		"remote":          remote,
		"wrapped remote":  declaringRBAC{RBACClient: remote},
		"undeclared fake": silentRBAC{RBACClient: &fakeRBACClient{own: scopedPermissions}},
	} {
		t.Run(name, func(t *testing.T) {
			names, err := NewAuthorizer(client).ListPermissions(context.Background(), alice)
			assert.Nil(t, names)
			var listErr *PermissionListError
			require.ErrorAs(t, err, &listErr)
			var scopeErr *NotCallerScopedError
			require.ErrorAs(t, err, &scopeErr)
			assert.NotEmpty(t, scopeErr.Client)
			assert.NotContains(t, err.Error(), "roles:assign")
		})
	}
	assert.Zero(t, ep.ownCalls, "a refused client is never asked")
}

// TestIsCallerScoped pins which RBAC clients answer ListOwnPermissions for
// the identity on ctx: go-qrdb's embedded client, and a wrapper that
// declares the client it wraps.
func TestIsCallerScoped(t *testing.T) {
	n, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	embedded := n.Client().RBAC()
	remote := qrdbtransport.NewRemoteRBACClient(&serviceAccountEndpoints{})

	assert.False(t, IsCallerScoped(nil))
	assert.True(t, IsCallerScoped(embedded))
	assert.True(t, IsCallerScoped(declaringRBAC{RBACClient: embedded}))
	assert.False(t, IsCallerScoped(remote))
	assert.False(t, IsCallerScoped(declaringRBAC{RBACClient: remote}))
	assert.False(t, IsCallerScoped(declaringRBAC{}))
	assert.False(t, IsCallerScoped(silentRBAC{RBACClient: embedded}))
	assert.True(t, IsCallerScoped(&fakeRBACClient{}))
}

// TestAuthorizer_ListPermissions_EmbeddedNodeListsCallersOwnGrants pins
// finding 3 of the #2727 review on a real first-boot node: the identity and
// tenant ListPermissions binds reach go-qrdb's role.ListOwnPermissions
// through the embedded transport, and every caller gets its own grants.
func TestAuthorizer_ListPermissions_EmbeddedNodeListsCallersOwnGrants(t *testing.T) {
	n, err := testutil.NewFirstBootNode(t)
	require.NoError(t, err)
	require.NoError(t, n.ProvisionTenant("acme"))
	a := NewAuthorizer(n.Client().RBAC())

	roleID := func(tenant, name string) string {
		t.Helper()
		id, err := n.RoleID(tenant, name)
		require.NoError(t, err)
		return id
	}
	list := func(ctx context.Context, id *Identity) []string {
		t.Helper()
		names, err := a.ListPermissions(ctx, id)
		require.NoError(t, err)
		return names
	}
	bg := context.Background()

	tenantUser := &Identity{Subject: "alice", TenantID: "acme", Roles: []string{roleID("acme", qrdbsdk.RoleNameUser)}}
	tenantAdmin := &Identity{Subject: "carol", TenantID: "acme", Roles: []string{roleID("acme", qrdbsdk.RoleNameAdmin)}}
	systemAdmin := &Identity{Subject: "root", TenantID: qrdbsdk.SystemTenantID, Roles: []string{roleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)}}

	user := list(bg, tenantUser)
	assert.Contains(t, user, "keys:sign")
	assert.NotContains(t, user, "roles:assign")

	admin := list(bg, tenantAdmin)
	assert.Contains(t, admin, "roles:assign")
	assert.NotEqual(t, user, admin, "each tenant caller gets its own grants")

	system := list(bg, systemAdmin)
	assert.Contains(t, system, "tenants:create:cross")

	// A caller with no tenant is the system caller, not refused as
	// unauthenticated; its identity is not mutated.
	unscoped := &Identity{Subject: "root", Roles: systemAdmin.Roles}
	assert.Equal(t, system, list(bg, unscoped))
	assert.Empty(t, unscoped.TenantID)

	// The identity passed in is the one listed, not one the request
	// context already carries.
	assert.Equal(t, user, list(WithIdentity(bg, systemAdmin), tenantUser))

	// A caller holding no role holds nothing. Roles resolve in the
	// caller's own tenant, so another tenant's Admin ID is no role there:
	// the listing is refused, not answered with that Admin's grants.
	assert.Empty(t, list(bg, &Identity{Subject: "bob", TenantID: "acme"}))
	borrowed := &Identity{Subject: "mallory", TenantID: "acme", Roles: systemAdmin.Roles}
	names, err := a.ListPermissions(bg, borrowed)
	assert.Nil(t, names)
	var listErr *PermissionListError
	require.ErrorAs(t, err, &listErr)
}
