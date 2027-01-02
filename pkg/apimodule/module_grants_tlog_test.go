// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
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
	"github.com/stretchr/testify/require"
)

// TestRegisterRoleGrants_TransparencyLog pins who appends to and who reads a
// tenant's transparency logs, and that each role holds the go-qrdb permission
// the node checks behind the xkms one.
func TestRegisterRoleGrants_TransparencyLog(t *testing.T) {
	RegisterRoleGrants()
	appends := []qrdbsdk.Permission{
		"transparency_log:append_external",
		"transparency_log:append_manifest_head", "transparency_log:revoke_manifest_head",
		"transparency_log:append_manifest_declaration", "transparency_log:revoke_manifest_declaration",
		"transparency_log:append_registry_revision", "vlog:append",
	}
	reads := []qrdbsdk.Permission{"transparency_log:get", "vlog:head", "vlog:proof"}
	for role, want := range map[string]struct{ appends, reads bool }{
		qrdbsdk.PermissionRoleAdmin:    {true, true},
		qrdbsdk.PermissionRoleOperator: {true, true},
		qrdbsdk.PermissionRoleUser:     {true, true},
		qrdbsdk.PermissionRoleAuditor:  {false, true},
		qrdbsdk.PermissionRoleSO:       {false, false},
	} {
		held := map[qrdbsdk.Permission]struct{}{}
		for _, p := range qrdbsdk.PermissionsForRole(role) {
			held[p] = struct{}{}
		}
		for _, p := range appends {
			require.Equal(t, want.appends, qrdbsdk.PermissionGranted(held, p), "%s on %s", p, role)
		}
		for _, p := range reads {
			require.Equal(t, want.reads, qrdbsdk.PermissionGranted(held, p), "%s on %s", p, role)
		}
	}
}
