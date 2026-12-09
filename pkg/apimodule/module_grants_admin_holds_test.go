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

	"github.com/jeremyhahn/go-qrdb/pkg/permission"
	"github.com/stretchr/testify/assert"
)

// After RegisterRoleGrants, go-qrdb's own view of the built-in Admin role
// must admit the xkms permissions an administrator exercises first: reading
// the CA certificate and listing backends. go-qrdb seeds the stored Admin role
// from this registry, so a gap here is a 403 for the system administrator.
func TestRegisterRoleGrants_SystemAdminHoldsCertsReadAndBackendsList(t *testing.T) {
	RegisterRoleGrants()

	held := map[permission.Permission]struct{}{}
	for _, p := range permission.RolePermissions(permission.RoleAdmin) {
		held[p] = struct{}{}
	}
	for _, want := range []permission.Permission{"certs:read", "backends:list"} {
		assert.True(t, permission.Granted(held, want), "admin must hold %s", want)
		assert.True(t, permission.HasRoleGrant(permission.RoleAdmin, want), "admin grant for %s", want)
	}
}
