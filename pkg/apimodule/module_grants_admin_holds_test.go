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
