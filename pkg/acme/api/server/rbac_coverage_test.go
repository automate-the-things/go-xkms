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

//go:build !integration

package server

import (
	"bytes"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	db "github.com/jeremyhahn/go-qrdb/sdk/go/transport"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- MCP Role Handler Tests ---

func TestMCP_CreateRole_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		role: &db.Role{
			ID:          "role-1",
			Name:        "editor",
			TenantID:    "tenant-1",
			Permissions: []string{"read", "write"},
		},
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"role": map[string]interface{}{
			"name":        "editor",
			"permissions": []string{"read", "write"},
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createRole",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
	assert.NotNil(t, resp.Result)
}

func TestMCP_CreateRole_InvalidParams(t *testing.T) {
	mockTenant := &mockTenantService{}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createRole",
		Params:  json.RawMessage(`[1,2,3]`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_CreateRole_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		createRoleErr: errors.New("creation failed"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"role": map[string]interface{}{
			"name": "editor",
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createRole",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_GetRole_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		role: &db.Role{
			ID:       "role-1",
			Name:     "admin",
			TenantID: "tenant-1",
		},
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "tenant-1",
		"roleId":   "role-1",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getRole",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
}

func TestMCP_GetRole_InvalidParams(t *testing.T) {
	srv := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getRole",
		Params:  json.RawMessage(`"invalid"`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_GetRole_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		getRoleErr: errors.New("not found"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "tenant-1",
		"roleId":   "missing",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getRole",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_UpdateRole_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		role: &db.Role{
			ID:          "role-1",
			Name:        "updated-role",
			TenantID:    "tenant-1",
			Permissions: []string{"read", "write", "delete"},
		},
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"role": map[string]interface{}{
			"id":          "role-1",
			"name":        "updated-role",
			"permissions": []string{"read", "write", "delete"},
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.updateRole",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
}

func TestMCP_UpdateRole_InvalidParams(t *testing.T) {
	srv := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.updateRole",
		Params:  json.RawMessage(`123`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_UpdateRole_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		updateRoleErr: errors.New("update failed"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"role": map[string]interface{}{
			"id":   "role-1",
			"name": "updated",
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.updateRole",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_DeleteRole_Success(t *testing.T) {
	mockTenant := &mockTenantService{}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "tenant-1",
		"roleId":   "role-1",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteRole",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
}

func TestMCP_DeleteRole_InvalidParams(t *testing.T) {
	srv := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteRole",
		Params:  json.RawMessage(`true`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_DeleteRole_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		deleteRoleErr: errors.New("delete failed"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "tenant-1",
		"roleId":   "role-1",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteRole",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_ListRoles_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		roles: &db.ListRolesResponse{
			Roles: []*db.Role{
				{ID: "role-1", Name: "admin"},
			},
			Total:   1,
			HasMore: false,
		},
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"request": map[string]interface{}{
			"page":     1,
			"pageSize": 20,
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listRoles",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
}

func TestMCP_ListRoles_InvalidParams(t *testing.T) {
	srv := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listRoles",
		Params:  json.RawMessage(`false`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_ListRoles_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		listRolesErr: errors.New("list failed"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"request": map[string]interface{}{
			"page":     1,
			"pageSize": 20,
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listRoles",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

// --- MCP User Handler Tests ---

func TestMCP_CreateUser_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		user: &db.User{
			ID:        1,
			Username:  "alice",
			TenantID:  "tenant-1",
			RoleIDs:   []string{"role-1"},
			Lifecycle: string(qrdbsdk.LifecycleActive),
		},
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"user": map[string]interface{}{
			"username": "alice",
			"roleIDs":  []string{"role-1"},
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createUser",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
}

func TestMCP_CreateUser_InvalidParams(t *testing.T) {
	srv := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createUser",
		Params:  json.RawMessage(`[1,2,3]`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_CreateUser_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		createUserErr: errors.New("creation failed"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"user": map[string]interface{}{
			"username": "alice",
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createUser",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_GetUser_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		user: &db.User{
			ID:       1,
			Username: "alice",
			TenantID: "tenant-1",
		},
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "tenant-1",
		"userId":   "user-1",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getUser",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
}

func TestMCP_GetUser_InvalidParams(t *testing.T) {
	srv := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getUser",
		Params:  json.RawMessage(`"invalid"`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_GetUser_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		getUserErr: errors.New("not found"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "tenant-1",
		"userId":   "missing",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getUser",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_UpdateUser_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		user: &db.User{
			ID:       1,
			Username: "alice-updated",
			TenantID: "tenant-1",
			RoleIDs:  []string{"role-1", "role-3"},
		},
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"user": map[string]interface{}{
			"id":       "1",
			"username": "alice-updated",
			"roleIDs":  []string{"role-1", "role-3"},
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.updateUser",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
}

func TestMCP_UpdateUser_InvalidParams(t *testing.T) {
	srv := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.updateUser",
		Params:  json.RawMessage(`123`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_UpdateUser_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		updateUserErr: errors.New("update failed"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"user": map[string]interface{}{
			"id":       "1",
			"username": "updated",
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.updateUser",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_DeleteUser_Success(t *testing.T) {
	mockTenant := &mockTenantService{}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "tenant-1",
		"userId":   "user-1",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteUser",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
}

func TestMCP_DeleteUser_InvalidParams(t *testing.T) {
	srv := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteUser",
		Params:  json.RawMessage(`true`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_DeleteUser_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		deleteUserErr: errors.New("delete failed"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "tenant-1",
		"userId":   "user-1",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteUser",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_ListUsers_Success(t *testing.T) {
	mockTenant := &mockTenantService{
		users: &db.ListUsersResponse{
			Users: []*db.User{
				{ID: 1, Username: "alice"},
			},
			Total:   1,
			HasMore: false,
		},
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"request": map[string]interface{}{
			"page":     1,
			"pageSize": 20,
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listUsers",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.Nil(t, resp.Error)
}

func TestMCP_ListUsers_InvalidParams(t *testing.T) {
	srv := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listUsers",
		Params:  json.RawMessage(`false`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}

func TestMCP_ListUsers_ServiceError(t *testing.T) {
	mockTenant := &mockTenantService{
		listUsersErr: errors.New("list failed"),
	}
	srv := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "tenant-1",
		"request": map[string]interface{}{
			"page":     1,
			"pageSize": 20,
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listUsers",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	srv.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
	assert.NotNil(t, resp.Error)
}
