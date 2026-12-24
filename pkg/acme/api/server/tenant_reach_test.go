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
	"log/slog"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	caerrors "github.com/jeremyhahn/go-xkms/pkg/acme/errors"
)

// statusGRPCServer is a gRPC admin server whose gate grants exactly perms.
func statusGRPCServer(tenant *mockTenantService, perms ...qrdbsdk.Permission) *adminServiceServer {
	gate, _ := grantsGate(perms...)
	return NewAdminServiceServer(&mockAdminService{}, tenant, testLogger(), WithPermissionGate(gate)).(*adminServiceServer)
}

// TestGRPC_UpdateTenantStatus_CrossTenantNeedsCrossGrant proves a
// system-tenant caller that holds only the self-scoped tenants:update grant
// cannot move another tenant's status over gRPC: like REST, it needs
// tenants:update:cross, and the refusal comes before the go-qrdb write.
func TestGRPC_UpdateTenantStatus_CrossTenantNeedsCrossGrant(t *testing.T) {
	req := &adminv1.UpdateTenantStatusRequest{TenantId: "tenant-a", Status: "suspended"}

	t.Run("self-scoped grant is denied on another tenant", func(t *testing.T) {
		tenant := &mockTenantService{}
		_, err := statusGRPCServer(tenant, "tenants:update").
			UpdateTenantStatus(listTenantsIdentity(qrdbsdk.SystemTenantID), req)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
		assert.Empty(t, tenant.gotStatusTenantID, "the tenant service must not be reached")
	})

	t.Run("no gate is denied", func(t *testing.T) {
		tenant := &mockTenantService{}
		srv := NewAdminServiceServer(&mockAdminService{}, tenant, testLogger()).(*adminServiceServer)
		_, err := srv.UpdateTenantStatus(listTenantsIdentity(qrdbsdk.SystemTenantID), req)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))
		assert.Empty(t, tenant.gotStatusTenantID)
	})

	t.Run("no identity is unauthenticated", func(t *testing.T) {
		tenant := &mockTenantService{}
		_, err := statusGRPCServer(tenant, qrdbsdk.PermissionTenantsUpdateCross).
			UpdateTenantStatus(context.Background(), req)
		assert.Equal(t, codes.Unauthenticated, status.Code(err))
		assert.Empty(t, tenant.gotStatusTenantID)
	})

	t.Run("cross grant is allowed", func(t *testing.T) {
		tenant := &mockTenantService{}
		_, err := statusGRPCServer(tenant, qrdbsdk.PermissionTenantsUpdateCross).
			UpdateTenantStatus(listTenantsIdentity(qrdbsdk.SystemTenantID), req)
		require.NoError(t, err)
		assert.Equal(t, "tenant-a", tenant.gotStatusTenantID)
	})

	t.Run("own tenant needs only the self grant", func(t *testing.T) {
		tenant := &mockTenantService{}
		_, err := statusGRPCServer(tenant, "tenants:update").UpdateTenantStatus(listTenantsIdentity(qrdbsdk.SystemTenantID),
			&adminv1.UpdateTenantStatusRequest{TenantId: qrdbsdk.SystemTenantID, Status: "active"})
		require.NoError(t, err)
		assert.Equal(t, qrdbsdk.SystemTenantID, tenant.gotStatusTenantID)
	})
}

// TestGRPC_UpdateTenantStatus_MalformedIsInvalidArgument proves an omitted
// tenant ID, which the tenant service refuses as malformed input, answers
// InvalidArgument and not Internal.
func TestGRPC_UpdateTenantStatus_MalformedIsInvalidArgument(t *testing.T) {
	tenant := &mockTenantService{updateStatusErr: caerrors.MalformedError("admin: invalid input - tenant_id: tenant ID is required")}
	_, err := statusGRPCServer(tenant).UpdateTenantStatus(listTenantsIdentity(qrdbsdk.SystemTenantID),
		&adminv1.UpdateTenantStatusRequest{Status: "active"})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

// TestGRPC_UpdateTenantStatus_BackendDetailWithheld proves a go-qrdb read or
// write failure answers a fixed Internal message, its cause logged
// server-side and never sent to the caller.
func TestGRPC_UpdateTenantStatus_BackendDetailWithheld(t *testing.T) {
	var logs bytes.Buffer
	tenant := &mockTenantService{updateStatusErr: caerrors.StorageFailureError("admin: failed to update tenant status: %s", "qrdb raft term 7 leader lost")}
	srv := NewAdminServiceServer(&mockAdminService{}, tenant, slog.New(slog.NewTextHandler(&logs, nil))).(*adminServiceServer)

	_, err := srv.UpdateTenantStatus(listTenantsIdentity("tenant-1"), &adminv1.UpdateTenantStatusRequest{TenantId: "tenant-1", Status: "active"})
	st, ok := status.FromError(err)
	require.True(t, ok)
	assert.Equal(t, codes.Internal, st.Code())
	assert.Equal(t, "internal error", st.Message())
	assert.Contains(t, logs.String(), "qrdb raft term 7 leader lost")
}

// statusMCPServer is an MCP admin server whose gate grants exactly perms.
func statusMCPServer(tenant *mockTenantService, perms ...qrdbsdk.Permission) *MultiProtocolServer {
	gate, _ := grantsGate(perms...)
	s := &MultiProtocolServer{config: DefaultConfig(), logger: testLogger(), gate: gate, tenantService: tenant}
	s.initMCPHandlers()
	return s
}

// mcpStatusCall posts admin.updateTenantStatus with params as the caller of
// tenant callerTenant, and returns the raw response body.
func mcpStatusCall(t *testing.T, s *MultiProtocolServer, callerTenant string, params json.RawMessage) []byte {
	t.Helper()
	body, err := json.Marshal(MCPRequest{JSONRPC: "2.0", Method: "admin.updateTenantStatus", Params: params, ID: 1})
	require.NoError(t, err)
	req := httptest.NewRequest(http.MethodPost, "/mcp", bytes.NewBuffer(body))
	req = req.WithContext(listTenantsIdentity(callerTenant))
	rec := httptest.NewRecorder()
	s.handleMCP(rec, req)
	return rec.Body.Bytes()
}

func decodeMCP(t *testing.T, raw []byte) MCPResponse {
	t.Helper()
	var resp MCPResponse
	require.NoError(t, json.Unmarshal(raw, &resp))
	return resp
}

// TestMCP_UpdateTenantStatus_CrossTenantNeedsCrossGrant proves the MCP
// dispatch applies the same target-dependent grant as REST and gRPC.
func TestMCP_UpdateTenantStatus_CrossTenantNeedsCrossGrant(t *testing.T) {
	params := json.RawMessage(`{"tenantId":"tenant-a","status":"suspended"}`)

	tenant := &mockTenantService{}
	resp := decodeMCP(t, mcpStatusCall(t, statusMCPServer(tenant, "tenants:update"), qrdbsdk.SystemTenantID, params))
	require.NotNil(t, resp.Error)
	assert.Equal(t, -32003, resp.Error.Code)
	assert.Nil(t, resp.Error.Data)
	assert.Empty(t, tenant.gotStatusTenantID, "the tenant service must not be reached")

	tenant = &mockTenantService{}
	resp = decodeMCP(t, mcpStatusCall(t, statusMCPServer(tenant, "tenants:update", qrdbsdk.PermissionTenantsUpdateCross), qrdbsdk.SystemTenantID, params))
	assert.Nil(t, resp.Error)
	assert.Equal(t, "tenant-a", tenant.gotStatusTenantID)
}

// TestMCP_UpdateTenantStatus_ResultOnTheWire proves a committed move answers
// a JSON-RPC response that carries the result member.
func TestMCP_UpdateTenantStatus_ResultOnTheWire(t *testing.T) {
	raw := mcpStatusCall(t, statusMCPServer(&mockTenantService{}, "tenants:update"), "tenant-1",
		json.RawMessage(`{"tenantId":"tenant-1","status":"suspended"}`))
	var members map[string]json.RawMessage
	require.NoError(t, json.Unmarshal(raw, &members))
	assert.Contains(t, members, "result")
	assert.NotContains(t, members, "error")
}

// TestMCP_UpdateTenantStatus_MalformedParams proves a missing tenant ID or a
// parameter of the wrong JSON type answers -32602, before the service.
func TestMCP_UpdateTenantStatus_MalformedParams(t *testing.T) {
	for name, params := range map[string]string{
		"missing tenantId":   `{"status":"suspended"}`,
		"tenantId is number": `{"tenantId":7,"status":"suspended"}`,
		"status is object":   `{"tenantId":"tenant-1","status":{}}`,
	} {
		t.Run(name, func(t *testing.T) {
			tenant := &mockTenantService{}
			resp := decodeMCP(t, mcpStatusCall(t, statusMCPServer(tenant, "tenants:update"), "tenant-1", json.RawMessage(params)))
			require.NotNil(t, resp.Error)
			assert.Equal(t, -32602, resp.Error.Code)
			assert.Empty(t, tenant.gotStatusTenantID)
		})
	}
}
