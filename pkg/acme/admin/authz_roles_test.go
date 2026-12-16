//go:build codec_json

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

package admin

import (
	"context"
	"errors"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	db "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

var errGrantDenied = errors.New("permission denied")

// grantTableRBAC grants each role exactly the permissions listed for it.
type grantTableRBAC struct {
	grants map[string][]string
}

func (g *grantTableRBAC) Authorize(_ context.Context, id *db.Identity, resource, action string) error {
	if id == nil {
		return errGrantDenied
	}
	want := resource + ":" + action
	for _, r := range id.Roles {
		for _, p := range g.grants[r] {
			if p == want {
				return nil
			}
		}
	}
	return errGrantDenied
}

func (g *grantTableRBAC) ListPermissions(_ context.Context, _ *db.Identity) ([]db.PermissionInfo, error) {
	return nil, nil
}

func (g *grantTableRBAC) ListOwnPermissions(ctx context.Context) ([]db.PermissionInfo, error) {
	return g.ListPermissions(ctx, nil)
}

// TestPermissionGate_AdminRoleCreatesAndUpdatesRolesPerQrdb: the gate adds no
// rule of its own to go-qrdb's answer. An identity holding only the built-in
// admin role (by name or by tenant role ID) creates and updates roles when
// go-qrdb grants them, and is refused when go-qrdb refuses.
func TestPermissionGate_AdminRoleCreatesAndUpdatesRolesPerQrdb(t *testing.T) {
	adminRoleID := qrdbsdk.SystemRoleID("t1", qrdbsdk.RoleNameAdmin)
	granting := NewPermissionGate(auth.NewAuthorizer(&grantTableRBAC{grants: map[string][]string{
		qrdbsdk.RoleNameAdmin: {"roles:create", "roles:update"},
		adminRoleID:           {"roles:create", "roles:update"},
	}}), discardLogger())
	denying := NewPermissionGate(auth.NewAuthorizer(&grantTableRBAC{grants: map[string][]string{
		qrdbsdk.RoleNameAdmin: {"roles:delete"},
		adminRoleID:           {"roles:delete"},
	}}), discardLogger())
	require.True(t, granting.Enforcing())

	for _, role := range []string{qrdbsdk.RoleNameAdmin, adminRoleID} {
		for _, action := range []string{auth.ActionCreate, auth.ActionUpdate} {
			ctx := auth.WithIdentity(context.Background(), &auth.Identity{
				Subject: "tester", TenantID: "t1", Roles: []string{role},
			})
			assert.NoError(t, granting.Authorize(ctx, auth.ResourceRoles, action), "granted %s %s", role, action)
			assert.Error(t, denying.Authorize(ctx, auth.ResourceRoles, action), "denied %s %s", role, action)
		}
	}
}
