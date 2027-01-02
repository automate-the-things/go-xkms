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

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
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
