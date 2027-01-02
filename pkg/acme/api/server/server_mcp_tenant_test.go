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

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- MCP Tenant Not Found Error Test ---

func TestMCP_TenantNotFoundError(t *testing.T) {
	mockTenant := &mockTenantService{
		getTenantErr: admin.ErrTenantNotFound,
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{"tenantId": "nonexistent"}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getTenant",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	server.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)

	// ErrTenantNotFound should map to "Not found" error code
	assert.NotNil(t, resp.Error)
	assert.Equal(t, -32001, resp.Error.Code)
	assert.Equal(t, "Not found", resp.Error.Message)
}

// --- MCP Service Error Tests ---

func TestCov90_MCP_CreateTenant_DBError(t *testing.T) {
	mockTenant := &mockTenantService{
		createTenantErr: errors.New("creation failed"),
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{"id": "test-tenant", "name": "Test"}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createTenant",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	server.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)

	assert.NotNil(t, resp.Error)
}

func TestCov90_MCP_GetTenant_DBError(t *testing.T) {
	mockTenant := &mockTenantService{
		getTenantErr: errors.New("not found"),
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{"tenantId": "missing"}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getTenant",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	server.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)

	assert.NotNil(t, resp.Error)
}

func TestCov90_MCP_UpdateTenant_DBError(t *testing.T) {
	mockTenant := &mockTenantService{
		updateTenantErr: errors.New("update failed"),
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "test-tenant",
		"name":     "Updated",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.updateTenant",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	server.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)

	assert.NotNil(t, resp.Error)
}

func TestCov90_MCP_DeleteTenant_DBError(t *testing.T) {
	mockTenant := &mockTenantService{
		deleteTenantErr: errors.New("delete failed"),
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{"tenantId": "test-tenant"}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteTenant",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	server.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)

	assert.NotNil(t, resp.Error)
}

func TestCov90_MCP_ListTenants_DBError(t *testing.T) {
	mockTenant := &mockTenantService{
		listTenantsErr: errors.New("list failed"),
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{"page": 1, "per_page": 20}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listTenants",
		Params:  paramsJSON,
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	server.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)

	assert.NotNil(t, resp.Error)
}

// --- MCP Invalid Params Tests ---

func TestCov90_MCP_UpdateTenant_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.updateTenant",
		Params:  json.RawMessage(`123`), // Number instead of object
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	server.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)

	assert.NotNil(t, resp.Error)
}

func TestCov90_MCP_DeleteTenant_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteTenant",
		Params:  json.RawMessage(`null`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	server.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)
}

func TestCov90_MCP_ListTenants_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, &mockTenantService{
		tenants:    []*admin.TenantInfo{},
		pagination: &admin.Pagination{},
	})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listTenants",
		Params:  json.RawMessage(`"invalid"`),
		ID:      1,
	}
	body, _ := json.Marshal(mcpReq)

	req := mcpAuthenticatedRequest(httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body)))
	rec := httptest.NewRecorder()

	server.handleMCP(rec, req)

	var resp MCPResponse
	err := json.NewDecoder(rec.Body).Decode(&resp)
	require.NoError(t, err)

	assert.NotNil(t, resp.Error)
}
