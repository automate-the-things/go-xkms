package server

import (
	"context"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestServer_DefaultRolesUsersInvite proves row authz-device-onboarding's
// "users:invite ... on the default roles" against the server's production
// RBAC: each built-in role go-qrdb derives from its grant registry is bound
// by role ID alone (no ScopePermissions), and the verdict for users:invite
// and users:create is go-qrdb's own grant table at the pinned sdk/go
// (pkg/permission/builtin_role_grants.go): SO and Admin hold both, Operator,
// User and Auditor hold neither. go-xkms grants neither permission to any
// role itself. Owner is left out: it is not derived from the registry (it is
// every permission) and strict separation of duties strips it.
//
// A role held in one tenant mints nothing in another: the same role ID,
// presented by an identity of another tenant, is refused.
func TestServer_DefaultRolesUsersInvite(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := qrdbBarrierConfig(t)
	cfg.Auth.EnableRBAC = true
	server, err := New(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, server.Shutdown()) }()
	require.True(t, server.rbacAuthorizer.Enabled(), "RBAC is enabled")

	const otherTenant = "tenant-default-roles-other"
	perms := []qrdbsdk.Permission{qrdbsdk.PermissionUsersInvite, qrdbsdk.PermissionUsersCreate}
	roles := []struct {
		name  string
		mints bool
	}{
		{qrdbsdk.RoleNameSO, true},
		{qrdbsdk.RoleNameAdmin, true},
		{qrdbsdk.RoleNameOperator, false},
		{qrdbsdk.RoleNameUser, false},
		{qrdbsdk.RoleNameAuditor, false},
	}

	ctx := context.Background()
	minting, refused := 0, 0
	for _, r := range roles {
		t.Run(r.name, func(t *testing.T) {
			roleID := qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, r.name)
			own := &auth.Identity{
				Subject:  "default-role:" + r.name,
				TenantID: qrdbsdk.SystemTenantID,
				Roles:    []string{roleID},
			}
			foreign := &auth.Identity{
				Subject:  "default-role:" + r.name,
				TenantID: otherTenant,
				Roles:    []string{roleID},
			}
			for _, perm := range perms {
				res, act := qrdbsdk.PermissionResource(perm), qrdbsdk.PermissionAction(perm)
				err := server.rbacAuthorizer.Authorize(ctx, own, res, act)
				if r.mints {
					require.NoError(t, err, "%s holds %s by default", r.name, perm)
				} else {
					require.Error(t, err, "%s does not hold %s by default", r.name, perm)
				}
				require.Error(t, server.rbacAuthorizer.Authorize(ctx, foreign, res, act),
					"%s of the system tenant grants no %s in another tenant", r.name, perm)
			}
		})
		if r.mints {
			minting++
		} else {
			refused++
		}
	}
	require.Positive(t, minting, "at least one default role mints invitations")
	require.Positive(t, refused, "at least one default role is refused")
}
