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
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"github.com/gorilla/mux"
	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	"github.com/stretchr/testify/assert"

	"github.com/jeremyhahn/go-xkms/pkg/auth"
)

// TestRegisterAuthorizedRoutes_AdminRoleCreatesAndUpdatesRoles drives the
// router the unified server mounts (RegisterAuthorizedRoutes, whose host has
// already authorized each route on go-qrdb's grants): a caller holding only
// the first-boot Admin role ID, which go-qrdb grants roles:create and
// roles:update, reaches the role create and update handlers. The router adds
// no authorization of its own to the host's answer.
func TestRegisterAuthorizedRoutes_AdminRoleCreatesAndUpdatesRoles(t *testing.T) {
	adminRoleID := qrdbsdk.SystemRoleID("t1", qrdbsdk.RoleNameAdmin)
	rbac := &grantTableRBAC{grants: map[string][]string{
		adminRoleID: {"roles:create", "roles:update", "roles:delete"},
	}}
	gate := NewPermissionGate(auth.NewAuthorizer(rbac), discardLogger())
	router := mux.NewRouter()
	NewTenantHandlers(newAuthzMockTenantService(), discardLogger()).RegisterAuthorizedRoutes(router, nil, gate)

	cases := []struct {
		name   string
		method string
		path   string
	}{
		{"admin create", http.MethodPost, "/api/v1/tenants/t1/roles"},
		{"admin update", http.MethodPut, "/api/v1/tenants/t1/roles/r1"},
		{"admin delete", http.MethodDelete, "/api/v1/tenants/t1/roles/r1"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			req := httptest.NewRequest(tc.method, tc.path, strings.NewReader(`{"name":"r1"}`))
			req.Header.Set("Content-Type", "application/json")
			user := &AuthenticatedUser{UserID: "test-subject", TenantID: "t1", Roles: []string{adminRoleID}}
			req = req.WithContext(withUser(req.Context(), user))
			rec := httptest.NewRecorder()
			router.ServeHTTP(rec, req)
			assert.NotEqual(t, http.StatusForbidden, rec.Code)
		})
	}
}
