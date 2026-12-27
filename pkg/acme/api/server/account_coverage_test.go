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
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// --- MCP Account Operations Tests ---

func TestMCP_ListAccounts_Success(t *testing.T) {
	now := time.Now()
	mockAdmin := &mockAdminService{
		accounts: []*admin.AccountInfo{
			{
				ID:        123,
				Status:    "valid",
				CreatedAt: now,
			},
		},
		pagination: &admin.Pagination{Page: 1, PerPage: 10, Total: 1},
	}
	server := newTestServer(mockAdmin, nil)

	params := map[string]interface{}{
		"page":     1,
		"per_page": 10,
		"status":   "valid",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listAccounts",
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

	assert.Nil(t, resp.Error)
	assert.NotNil(t, resp.Result)

	result, ok := resp.Result.(map[string]interface{})
	require.True(t, ok)
	accounts, ok := result["accounts"].([]interface{})
	require.True(t, ok)
	assert.Len(t, accounts, 1)
}

func TestMCP_ListAccounts_Error(t *testing.T) {
	mockAdmin := &mockAdminService{
		listAccountsErr: errors.New("database error"),
	}
	server := newTestServer(mockAdmin, nil)

	params := map[string]interface{}{
		"page":     1,
		"per_page": 10,
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listAccounts",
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
	assert.Equal(t, -32603, resp.Error.Code)
}

func TestMCP_ListAccounts_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)

	// Invalid params - array instead of object
	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listAccounts",
		Params:  json.RawMessage(`[1, 2, 3]`),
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

func TestMCP_GetAccount_Success(t *testing.T) {
	now := time.Now()
	mockAdmin := &mockAdminService{
		account: &admin.AccountInfo{
			ID:                   123,
			Status:               "valid",
			Contact:              []string{"admin@example.com"},
			TermsOfServiceAgreed: true,
			CreatedAt:            now,
		},
	}
	server := newTestServer(mockAdmin, nil)

	params := map[string]interface{}{
		"account_id": 123,
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getAccount",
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

	assert.Nil(t, resp.Error)
	assert.NotNil(t, resp.Result)
}

func TestMCP_GetAccount_NotFound(t *testing.T) {
	mockAdmin := &mockAdminService{
		getAccountErr: admin.ErrAccountNotFound,
	}
	server := newTestServer(mockAdmin, nil)

	params := map[string]interface{}{
		"account_id": 999,
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getAccount",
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
	assert.Equal(t, -32001, resp.Error.Code)
}

func TestMCP_GetAccount_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)

	// Invalid params - array instead of object
	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getAccount",
		Params:  json.RawMessage(`["not", "an", "object"]`),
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

func TestMCP_DisableAccount_Success(t *testing.T) {
	mockAdmin := &mockAdminService{}
	server := newTestServer(mockAdmin, nil)

	params := map[string]interface{}{
		"account_id": 123,
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.disableAccount",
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

	assert.Nil(t, resp.Error)
}

func TestMCP_DisableAccount_Error(t *testing.T) {
	mockAdmin := &mockAdminService{
		disableErr: errors.New("disable failed"),
	}
	server := newTestServer(mockAdmin, nil)

	params := map[string]interface{}{
		"account_id": 123,
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.disableAccount",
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
	assert.Equal(t, -32603, resp.Error.Code)
}

func TestMCP_DisableAccount_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)

	// Invalid params - array instead of object
	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.disableAccount",
		Params:  json.RawMessage(`[123]`),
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

// --- MCP Order Not Found Error Test ---

func TestMCP_OrderNotFoundError(t *testing.T) {
	mockAdmin := &mockAdminService{
		getAccountErr: admin.ErrOrderNotFound,
	}
	server := newTestServer(mockAdmin, nil)

	params := map[string]interface{}{
		"account_id": 123,
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getAccount",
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

	// ErrOrderNotFound should map to "Not found" error code
	assert.NotNil(t, resp.Error)
	assert.Equal(t, -32001, resp.Error.Code)
	assert.Equal(t, "Not found", resp.Error.Message)
}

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
