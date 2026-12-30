package server

import (
	"context"
	"crypto/fips140"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// TestServer_DefaultRolesUsersInvite proves, through the server's production
// authorizer, that a caller bound to a go-qrdb default role by its system role
// ID holds users:invite and users:create exactly as go-qrdb's grant table
// (pkg/permission/builtin_role_grants.go) grants them: SO, Admin and Owner do,
// Operator, User and Auditor do not. No caller carries ScopePermissions.
func TestServer_DefaultRolesUsersInvite(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := qrdbBarrierConfig(t)
	cfg.Auth.EnableRBAC = true
	server, err := New(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, server.Shutdown()) }()
	require.True(t, server.rbacAuthorizer.Enabled(), "RBAC is enabled")

	ctx := context.Background()
	authorize := func(id *auth.Identity, perm qrdbsdk.Permission) error {
		return server.rbacAuthorizer.Authorize(ctx, id,
			qrdbsdk.PermissionResource(perm), qrdbsdk.PermissionAction(perm))
	}

	tests := []struct {
		role    string
		allowed bool
	}{
		{role: qrdbsdk.RoleNameSO, allowed: true},
		{role: qrdbsdk.RoleNameAdmin, allowed: true},
		{role: qrdbsdk.RoleNameOperator, allowed: false},
		{role: qrdbsdk.RoleNameUser, allowed: false},
		{role: qrdbsdk.RoleNameAuditor, allowed: false},
		// In FIPS mode go-qrdb separates duties and the Owner role grants nothing.
		{role: qrdbsdk.RoleNameOwner, allowed: !fips140.Enabled()},
	}
	for _, tc := range tests {
		t.Run(tc.role, func(t *testing.T) {
			caller := &auth.Identity{
				Subject:  tc.role + "-caller",
				TenantID: qrdbsdk.SystemTenantID,
				Roles:    []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, tc.role)},
			}
			for _, perm := range []qrdbsdk.Permission{qrdbsdk.PermissionUsersInvite, qrdbsdk.PermissionUsersCreate} {
				err := authorize(caller, perm)
				if tc.allowed {
					require.NoError(t, err, "%s holds %s", tc.role, perm)
				} else {
					require.Error(t, err, "%s does not hold %s", tc.role, perm)
				}
			}
		})
	}

	t.Run("foreign-tenant", func(t *testing.T) {
		caller := &auth.Identity{
			Subject:  "acme-admin-caller",
			TenantID: "acme",
			Roles:    []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)},
		}
		require.Error(t, authorize(caller, qrdbsdk.PermissionUsersInvite),
			"another tenant's caller holding the system Admin role ID is refused users:invite")
	})
}
