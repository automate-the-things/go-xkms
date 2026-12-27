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

// TestServer_DefaultRolesDevicesOnboard proves, through the server's
// production authorizer, row authz-device-onboarding's "device onboarding is
// a permission, never a role ... on the default roles": go-qrdb's
// devices:onboard (sdk/go PermissionDevicesOnboard) is held by the default
// roles exactly as go-qrdb's grant table (pkg/permission/builtin_role_grants.go)
// grants it: Admin and Owner (every permission) do; SO, Operator, User and
// Auditor do not. go-xkms grants it to no role itself.
//
// devices:onboard is ScopeSelf: a role held in one tenant onboards nothing in
// another, so another tenant's caller presenting the system Admin role ID is
// refused.
func TestServer_DefaultRolesDevicesOnboard(t *testing.T) {
	xkms.Reset()
	defer xkms.Reset()

	cfg := qrdbBarrierConfig(t)
	cfg.Auth.EnableRBAC = true
	server, err := New(cfg)
	require.NoError(t, err)
	defer func() { require.NoError(t, server.Shutdown()) }()
	require.True(t, server.rbacAuthorizer.Enabled(), "RBAC is enabled")

	ctx := context.Background()
	perm := qrdbsdk.PermissionDevicesOnboard
	require.Equal(t, qrdbsdk.Permission("devices:onboard"), perm)
	authorize := func(id *auth.Identity) error {
		return server.rbacAuthorizer.Authorize(ctx, id,
			qrdbsdk.PermissionResource(perm), qrdbsdk.PermissionAction(perm))
	}

	tests := []struct {
		role    string
		allowed bool
	}{
		{role: qrdbsdk.RoleNameSO, allowed: false},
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
				Subject:  tc.role + "-onboard-caller",
				TenantID: qrdbsdk.SystemTenantID,
				Roles:    []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, tc.role)},
			}
			if tc.allowed {
				require.NoError(t, authorize(caller), "%s holds %s", tc.role, perm)
			} else {
				require.Error(t, authorize(caller), "%s does not hold %s", tc.role, perm)
			}
		})
	}

	t.Run("foreign-tenant", func(t *testing.T) {
		caller := &auth.Identity{
			Subject:  "acme-admin-onboard-caller",
			TenantID: "acme",
			Roles:    []string{qrdbsdk.SystemRoleID(qrdbsdk.SystemTenantID, qrdbsdk.RoleNameAdmin)},
		}
		require.Error(t, authorize(caller),
			"another tenant's caller holding the system Admin role ID is refused devices:onboard")
	})
}
