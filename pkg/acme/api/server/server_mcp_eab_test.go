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

// --- MCP Service Error Tests ---

func TestCov90_MCP_CreateEAB_DBError(t *testing.T) {
	mockTenant := &mockTenantService{
		createEABErr: errors.New("creation failed"),
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "test-tenant",
		"purpose":  "account-binding",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createEAB",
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

func TestCov90_MCP_GetEAB_DBError(t *testing.T) {
	mockTenant := &mockTenantService{
		getEABErr: errors.New("not found"),
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "test-tenant",
		"kid":      "missing",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getEAB",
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

func TestCov90_MCP_DeleteEAB_DBError(t *testing.T) {
	mockTenant := &mockTenantService{
		deleteEABErr: errors.New("delete failed"),
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]string{
		"tenantId": "test-tenant",
		"kid":      "eab-123",
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteEAB",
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

func TestCov90_MCP_ListEABs_DBError(t *testing.T) {
	mockTenant := &mockTenantService{
		listEABsErr: errors.New("list failed"),
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId": "test-tenant",
		"page":     1,
		"per_page": 20,
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listEABs",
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

func TestCov90_MCP_CreateEAB_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createEAB",
		Params:  json.RawMessage(`{"tenantId": 123}`),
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

func TestCov90_MCP_GetEAB_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getEAB",
		Params:  json.RawMessage(`[1, 2]`),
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

func TestCov90_MCP_DeleteEAB_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.deleteEAB",
		Params:  json.RawMessage(`true`),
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

func TestCov90_MCP_ListEABs_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, &mockTenantService{})

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listEABs",
		Params:  json.RawMessage(`false`),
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

// --- MCP with EAB Device Info Test ---

func TestCov90_MCP_CreateEAB_WithDeviceInfo(t *testing.T) {
	expiry := time.Now().Add(24 * time.Hour)
	mockTenant := &mockTenantService{
		createEABResp: &admin.CreateEABResponse{
			ID:        "eab-123",
			MACKey:    "mac-key",
			Algorithm: "HS256",
			ExpiresAt: &expiry,
		},
	}
	server := newTestServer(&mockAdminService{}, mockTenant)

	params := map[string]interface{}{
		"tenantId":        "test-tenant",
		"purpose":         "device-attestation",
		"expires_in_days": 30,
		"device_info": map[string]interface{}{
			"device_id":    "device-1",
			"manufacturer": "ACME",
		},
	}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.createEAB",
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
