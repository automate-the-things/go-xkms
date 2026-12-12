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

package auth

import (
	"go/ast"
	"go/parser"
	"go/token"
	"strconv"
	"strings"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestAudit_NoCrossTenantRead pins go-qrdb's audit contract that QueryAudit
// relies on: there is no cross-tenant audit permission (go-qrdb v0.28 removed
// audit:read:cross), so every caller, the system tenant included, reads only
// its own tenant's events. Should a cross-tenant read reappear upstream this
// fails, and the service's own-tenant confinement must be revisited.
func TestAudit_NoCrossTenantRead(t *testing.T) {
	assert.False(t, qrdbsdk.IsPermissionRegistered(qrdbsdk.Permission(ResourceAudit+":read:cross")))
	assert.True(t, qrdbsdk.IsPermissionRegistered(qrdbsdk.Permission(ResourceAudit+":"+ActionRead)))
	assert.True(t, qrdbsdk.HasPermissionRoleGrant(qrdbsdk.PermissionRoleAuditor, qrdbsdk.Permission(ResourceAudit+":"+ActionRead)))
}

// TestVocabulary_NoResourceGoQRDBReExports proves permissions.go declares no
// Resource* name for a family go-qrdb's SDK re-exports whole (row #2610):
// every users:*, roles:*, pin:*, piv:*, ssh:*, passwords:* and certs:* gate names a
// qrdbsdk.Permission* constant, so a local resource for one of those
// families could only drift from go-qrdb's own vocabulary. The check reads the source, so a
// re-added constant fails here even before any gate uses it.
func TestVocabulary_NoResourceGoQRDBReExports(t *testing.T) {
	reExported := map[string]bool{
		qrdbsdk.PermissionResource(qrdbsdk.PermissionUsersList):     true,
		qrdbsdk.PermissionResource(qrdbsdk.PermissionRolesList):     true,
		qrdbsdk.PermissionResource(qrdbsdk.PermissionPINRead):       true,
		qrdbsdk.PermissionResource(qrdbsdk.PermissionPIVRead):       true,
		qrdbsdk.PermissionResource(qrdbsdk.PermissionSSHRead):       true,
		qrdbsdk.PermissionResource(qrdbsdk.PermissionPasswordsRead): true,
		qrdbsdk.PermissionResource(qrdbsdk.PermissionCertsRead):     true,
		qrdbsdk.PermissionResource(qrdbsdk.PermissionKeysGet):       true,
	}

	file, err := parser.ParseFile(token.NewFileSet(), "permissions.go", nil, parser.SkipObjectResolution)
	require.NoError(t, err)

	var resources int
	ast.Inspect(file, func(n ast.Node) bool {
		spec, ok := n.(*ast.ValueSpec)
		if !ok {
			return true
		}
		for i, name := range spec.Names {
			if !strings.HasPrefix(name.Name, "Resource") || i >= len(spec.Values) {
				continue
			}
			lit, ok := spec.Values[i].(*ast.BasicLit)
			if !ok || lit.Kind != token.STRING {
				continue
			}
			value, err := strconv.Unquote(lit.Value)
			require.NoError(t, err)
			resources++
			assert.False(t, reExported[value],
				"%s = %q duplicates a go-qrdb permission family: gate on the qrdbsdk.Permission* constant instead", name.Name, value)
		}
		return false
	})
	require.NotZero(t, resources, "permissions.go must still declare the xkms-owned resources")
}
