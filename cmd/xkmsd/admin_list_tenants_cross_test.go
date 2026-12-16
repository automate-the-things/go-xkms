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

package main

import (
	"context"
	"testing"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbtransport "github.com/jeremyhahn/go-qrdb/sdk/go/transport"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

// permTenantsList is the ordinary tenant-list grant, the permission
// ListTenants' descriptor declares (api/proto/admin.proto).
const permTenantsList qrdbsdk.Permission = "tenants:list"

// TestAdminPlane_ListTenantsNeedsCrossGrantOnUnifiedListeners verifies the
// AdminService xkmsd publishes for the unified listener refuses to list every
// tenant to a system-tenant caller whose role holds tenants:list and nothing
// else, on gRPC and on the MCP tool AdminModule serves, while the first-boot
// administrator, who holds tenants:list:cross, still lists every tenant.
//
// The unified server's qrdb chain authorizes each admin RPC and MCP tool by
// its static descriptor permission, which for ListTenants is tenants:list:
// the role below passes that chain, as the first assertion shows, so the
// caller-dependent grant must hold in the published service itself.
func TestAdminPlane_ListTenantsNeedsCrossGrantOnUnifiedListeners(t *testing.T) {
	f := newAdminAuthzFixture(t)

	role, err := f.client.Roles().CreateRole(oracleContext(qrdbsdk.SystemTenantID), &qrdbtransport.CreateRoleRequest{
		Name:        "tenant-lister",
		TenantID:    qrdbsdk.SystemTenantID,
		Permissions: []string{string(permTenantsList)},
	})
	require.NoError(t, err)
	lister := &auth.Identity{Subject: "tenant-lister", TenantID: qrdbsdk.SystemTenantID, Roles: []string{role.ID}}
	require.NoError(t, f.authorizer.Authorize(context.Background(), lister,
		qrdbsdk.PermissionResource(permTenantsList), qrdbsdk.PermissionAction(permTenantsList)),
		"the role must pass the descriptor permission the unified chain checks")
	require.Error(t, f.authorizer.Authorize(context.Background(), lister,
		qrdbsdk.PermissionResource(qrdbsdk.PermissionTenantsListCross), qrdbsdk.PermissionAction(qrdbsdk.PermissionTenantsListCross)),
		"the role must not hold the cross-tenant list grant")

	listerCtx := auth.WithIdentity(context.Background(), lister)
	adminCtx := auth.WithIdentity(context.Background(), userIdentity(firstBootAdmin(t, f.client)))

	t.Run("gRPC", func(t *testing.T) {
		published := adminGRPCState.Load()
		require.NotNil(t, published, "finalizeAdminModule must publish the AdminService")
		svc := *published

		resp, err := svc.ListTenants(listerCtx, &adminv1.ListTenantsRequest{})
		require.Error(t, err, "a system-tenant role with tenants:list only listed every tenant")
		assert.Nil(t, resp)
		assert.Equal(t, codes.PermissionDenied, status.Code(err))

		resp, err = svc.ListTenants(adminCtx, &adminv1.ListTenantsRequest{})
		require.NoError(t, err)
		assert.True(t, containsTenant(resp, qrdbsdk.SystemTenantID),
			"the administrator's list lacks the system tenant: %v", resp.GetTenants())
	})

	t.Run("MCP", func(t *testing.T) {
		m, err := newAdminModule()
		require.NoError(t, err)
		srv := mcpserver.NewMCPServer("test", "0.0.0", mcpserver.WithToolCapabilities(true))
		m.RegisterMCP(srv)
		name := mcptool.ToolName("admin.listTenants")
		tool := srv.GetTool(name)
		require.NotNil(t, tool, "the ListTenants tool is not registered")
		require.Equal(t, permTenantsList, m.MCPToolPermissions()[name],
			"the unified MCP middleware authorizes the tool on tenants:list")

		res, err := tool.Handler(listerCtx, mcpgo.CallToolRequest{})
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.True(t, res.IsError, "a system-tenant role with tenants:list only listed every tenant over MCP: %+v", res.Content)

		res, err = tool.Handler(adminCtx, mcpgo.CallToolRequest{})
		require.NoError(t, err)
		require.NotNil(t, res)
		assert.False(t, res.IsError, "the administrator's ListTenants tool call failed: %+v", res.Content)
	})
}

// containsTenant reports whether resp lists the tenant id.
func containsTenant(resp *adminv1.ListTenantsResponse, id string) bool {
	for _, tenant := range resp.GetTenants() {
		if tenant.GetId() == id {
			return true
		}
	}
	return false
}
