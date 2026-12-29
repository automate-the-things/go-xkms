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

package mcp

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/require"
)

// The SDK admin client shapes its RBAC requests for xkmsd's REST routes
// ("roleIDs", a bare "id"); over MCP they must reach the RPC message's
// fields, as they do over gRPC, or the roles and the updated ID are lost.
func TestEncodeAdminRequest_RenamesRBACFields(t *testing.T) {
	tests := []struct {
		name    string
		service string
		method  string
		req     map[string]interface{}
		want    map[string]interface{}
	}{
		{
			name:    "user create roleIDs",
			service: "admin.user",
			method:  "create",
			req:     map[string]interface{}{"tenantId": "t1", "username": "alice", "roleIDs": []string{"r1", "r2"}},
			want:    map[string]interface{}{"tenantId": "t1", "username": "alice", "roleIds": []interface{}{"r1", "r2"}},
		},
		{
			name:    "user update id",
			service: "admin.user",
			method:  "update",
			req:     map[string]interface{}{"tenantId": "t1", "id": "u7", "roleIDs": []string{"r3"}},
			want:    map[string]interface{}{"tenantId": "t1", "userId": "u7", "roleIds": []interface{}{"r3"}},
		},
		{
			name:    "role update id",
			service: "admin.role",
			method:  "update",
			req:     map[string]interface{}{"tenantId": "t1", "id": "r9", "name": "ops"},
			want:    map[string]interface{}{"tenantId": "t1", "roleId": "r9", "name": "ops"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			md, err := adminMethod(tt.service, tt.method)
			require.NoError(t, err)
			raw, err := encodeAdminRequest(md, tt.req)
			require.NoError(t, err)
			var got map[string]interface{}
			require.NoError(t, json.Unmarshal(raw, &got))
			require.Equal(t, tt.want, got)
		})
	}
}

// The RBAC read responses reach the SDK's Role and User types under the
// names those types decode ("roleIDs", "hasMore"), as over gRPC.
func TestDecodeAdminResponse_RenamesRBACFields(t *testing.T) {
	md, err := adminMethod("admin.user", "list")
	require.NoError(t, err)
	data, err := decodeAdminResponse(md, json.RawMessage(
		`{"users":[{"id":"u1","tenantId":"t1","roleIds":["r1"],"createdAt":"c","updatedAt":"u"}],"total":1,"hasMore":true}`))
	require.NoError(t, err)
	require.Equal(t, true, data["hasMore"])
	require.NotContains(t, data, "has_more")
	users, ok := data["users"].([]interface{})
	require.True(t, ok)
	user, ok := users[0].(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, []interface{}{"r1"}, user["roleIDs"])
	require.Equal(t, "t1", user["tenantID"])
	require.Equal(t, "c", user["createdAt"])
	require.NotContains(t, user, "role_ids")

	md, err = adminMethod("admin.role", "list")
	require.NoError(t, err)
	data, err = decodeAdminResponse(md, json.RawMessage(`{"roles":[{"id":"r1","tenantId":"t1"}],"total":1,"hasMore":true}`))
	require.NoError(t, err)
	require.Contains(t, data, "hasMore")
	roles, ok := data["roles"].([]interface{})
	require.True(t, ok)
	role, ok := roles[0].(map[string]interface{})
	require.True(t, ok)
	require.Equal(t, "t1", role["tenantID"])
}
