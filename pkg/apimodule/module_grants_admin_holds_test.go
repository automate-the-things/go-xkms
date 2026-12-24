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

package apimodule

import (
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// After RegisterRoleGrants, go-qrdb's own view of the built-in Admin role
// must admit the xkms permissions an administrator exercises first: reading
// the CA certificate and listing backends. go-qrdb seeds the stored Admin role
// from this registry, so a gap here is a 403 for the system administrator.
func TestRegisterRoleGrants_SystemAdminHoldsCertsReadAndBackendsList(t *testing.T) {
	RegisterRoleGrants()

	held := map[qrdbsdk.Permission]struct{}{}
	for _, p := range qrdbsdk.PermissionsForRole(qrdbsdk.PermissionRoleAdmin) {
		held[p] = struct{}{}
	}
	for _, want := range []qrdbsdk.Permission{"certs:read", "backends:list"} {
		assert.True(t, qrdbsdk.PermissionGranted(held, want), "admin must hold %s", want)
		assert.True(t, qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAdmin, want), "admin grant for %s", want)
	}
}

// TestRegisterRoleGrants_AdminGrantsReachTheAdminRole pins that the role xkms
// registers the Admin grants on (qrdbsdk.PermissionRoleAdmin) is the built-in
// role a tenant's administrator is assigned (qrdbsdk.RoleNameAdmin, through
// SystemRoleID): the first admin xkms binds (pkg/xkms firstAdminBinder) holds
// SystemRoleID(tenant, RoleNameAdmin). Were the two names to part, every
// Admin grant here would land on a role no administrator holds.
func TestRegisterRoleGrants_AdminGrantsReachTheAdminRole(t *testing.T) {
	require.Equal(t, qrdbsdk.RoleNameAdmin, qrdbsdk.PermissionRoleAdmin,
		"the Admin grant role and the Admin system role must be one role")
	assert.Equal(t, qrdbsdk.SystemRoleID("tenant-x", qrdbsdk.RoleNameAdmin),
		qrdbsdk.SystemRoleID("tenant-x", qrdbsdk.PermissionRoleAdmin))
}
