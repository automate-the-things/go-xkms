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
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/jeremyhahn/go-xkms/pkg/acme/admin"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
)

// --- MCP Service Error Tests ---

func TestCov90_MCP_ListCertificates_DBError(t *testing.T) {
	mockAdmin := &mockAdminService{
		listCertsErr: errors.New("database connection failed"),
	}
	server := newTestServer(mockAdmin, nil)

	params := map[string]interface{}{"page": 1, "per_page": 10}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.listCertificates",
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

func TestCov90_MCP_RevokeCertificate_DBError(t *testing.T) {
	mockAdmin := &mockAdminService{
		revokeErr: errors.New("revocation failed due to storage error"),
	}
	server := newTestServer(mockAdmin, nil)

	params := map[string]string{"serial": "123456", "reason": "key compromise"}
	paramsJSON, _ := json.Marshal(params)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.revokeCertificate",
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

func TestCov90_MCP_GetStats_InternalError(t *testing.T) {
	mockAdmin := &mockAdminService{
		getStatsErr: errors.New("stats unavailable"),
	}
	server := newTestServer(mockAdmin, nil)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getStats",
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

func TestCov90_MCP_GetCertificate_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.getCertificate",
		Params:  json.RawMessage(`[1, 2, 3]`), // Array instead of object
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

func TestCov90_MCP_RevokeCertificate_InvalidParams(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)

	mcpReq := MCPRequest{
		JSONRPC: "2.0",
		Method:  "admin.revokeCertificate",
		Params:  json.RawMessage(`"invalid"`), // String instead of object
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

// --- Shutdown Error Path Tests ---

func TestCov90_Shutdown_WithRESTError(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)
	server.running.Store(true)

	// Create a real http.Server to test shutdown paths
	restServer := &http.Server{Addr: ":0"}
	server.restServer = restServer

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	// This will trigger an error since the server was never started
	err := server.Shutdown(ctx)

	// Should complete without hanging
	assert.NoError(t, err) // REST server shutdown doesn't error when not started
	assert.False(t, server.Running())
}

func TestCov90_Shutdown_WithGRPCServer(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)
	server.running.Store(true)

	// Create a gRPC server
	grpcServer := grpc.NewServer()
	server.grpcServer = grpcServer

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	err := server.Shutdown(ctx)

	assert.NoError(t, err)
	assert.False(t, server.Running())
}

func TestCov90_Shutdown_MultipleServers(t *testing.T) {
	server := newTestServer(&mockAdminService{}, nil)
	server.running.Store(true)

	// Set up multiple server types
	server.restServer = &http.Server{Addr: ":0"}
	server.grpcServer = grpc.NewServer()
	server.mcpServer = &http.Server{Addr: ":0"}

	ctx, cancel := context.WithTimeout(context.Background(), time.Second)
	defer cancel()

	err := server.Shutdown(ctx)

	assert.NoError(t, err)
	assert.False(t, server.Running())
}
