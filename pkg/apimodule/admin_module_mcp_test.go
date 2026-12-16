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

package apimodule

import (
	"context"
	"strings"
	"testing"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbv1 "github.com/jeremyhahn/go-qrdb/sdk/go/proto/qrdb/v1"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

var _ qrdbserver.ModuleMCPToolPermissioner = (*AdminModule)(nil)

// adminMCPToolName is the MCP tool name of the AdminService RPC method.
func adminMCPToolName(method string) string {
	return mcptool.ToolName("admin." + strings.ToLower(method[:1]) + method[1:])
}

// adminRPCPermission reads the qrdb.v1.permission option of an
// AdminService RPC.
func adminRPCPermission(t *testing.T, method string) string {
	t.Helper()
	svc := adminv1.File_api_proto_admin_proto.Services().ByName(
		protoreflect.Name("AdminService"))
	require.NotNil(t, svc)
	md := svc.Methods().ByName(protoreflect.Name(method))
	require.NotNil(t, md, method)
	opts, ok := md.Options().(*descriptorpb.MethodOptions)
	require.True(t, ok && opts != nil, "%s has no method options", method)
	perm, _ := proto.GetExtension(opts, qrdbv1.E_Permission).(string)
	return perm
}

// newAdminMCPServer registers m on a fresh mcp-go server.
func newAdminMCPServer(m *AdminModule) *mcpserver.MCPServer {
	srv := mcpserver.NewMCPServer("test", "0.0.0", mcpserver.WithToolCapabilities(true))
	m.RegisterMCP(srv)
	return srv
}

// callAdminTool calls the named tool's handler on srv.
func callAdminTool(t *testing.T, srv *mcpserver.MCPServer, tool, paramsJSON string) *mcpgo.CallToolResult {
	t.Helper()
	st := srv.GetTool(tool)
	require.NotNil(t, st, "tool %q not registered", tool)
	res, err := st.Handler(context.Background(), toolCallRequest(paramsJSON))
	require.NoError(t, err, "tool %q answered a protocol error", tool)
	require.NotNil(t, res, tool)
	return res
}

// adminToolText returns the text of a single-text tool result.
func adminToolText(t *testing.T, res *mcpgo.CallToolResult) string {
	t.Helper()
	require.NotEmpty(t, res.Content)
	text, ok := mcpgo.AsTextContent(res.Content[0])
	require.True(t, ok, "tool result is not text")
	return text.Text
}

func TestAdminModule_RegisterMCP_ServesAdminTools(t *testing.T) {
	m, err := NewAdminModule(nilAdminHTTP, testAdminRoutes,
		WithAdminGRPCService(func() adminv1.AdminServiceServer { return fakeAdminGRPC{} }))
	require.NoError(t, err)
	srv := newAdminMCPServer(m)

	desc := adminv1.AdminService_ServiceDesc
	require.NotEmpty(t, desc.Methods)
	tools := srv.ListTools()
	assert.Len(t, tools, len(desc.Methods), "one tool per AdminService method")
	for _, md := range desc.Methods {
		assert.Contains(t, tools, adminMCPToolName(md.MethodName), md.MethodName)
	}

	res := callAdminTool(t, srv, adminMCPToolName("GetStatus"), "")
	require.False(t, res.IsError, adminToolText(t, res))
	var status adminv1.CAStatus
	require.NoError(t, protojson.Unmarshal([]byte(adminToolText(t, res)), &status))
	assert.Equal(t, fakeAdminGRPCIdentity, status.GetIdentity())
	assert.True(t, status.GetInitialized())
}

func TestAdminModule_RegisterMCP_ParamsReachRPC(t *testing.T) {
	var seen []string
	fake := fakeAdminGRPC{seenTenants: &seen}
	m, err := NewAdminModule(nilAdminHTTP, testAdminRoutes,
		WithAdminGRPCService(func() adminv1.AdminServiceServer { return fake }))
	require.NoError(t, err)
	srv := newAdminMCPServer(m)
	tool := adminMCPToolName("GetTenant")

	res := callAdminTool(t, srv, tool, `{"tenantId":"tenant-mcp-7"}`)
	require.False(t, res.IsError, adminToolText(t, res))
	assert.Equal(t, []string{"tenant-mcp-7"}, seen)
	var info adminv1.TenantInfo
	require.NoError(t, protojson.Unmarshal([]byte(adminToolText(t, res)), &info))
	assert.Equal(t, "tenant-mcp-7", info.GetId())

	for _, bad := range []string{`{not-json`, `{"noSuchField":1}`, `{"tenantId":42}`} {
		res := callAdminTool(t, srv, tool, bad)
		assert.True(t, res.IsError, "params_json %q must answer a tool error", bad)
	}
	assert.Equal(t, []string{"tenant-mcp-7"}, seen, "a bad params_json reached the RPC")
}

func TestAdminModule_RegisterMCP_ComposingUnavailable(t *testing.T) {
	m, err := NewAdminModule(nilAdminHTTP, testAdminRoutes,
		WithAdminGRPCService(func() adminv1.AdminServiceServer { return nil }))
	require.NoError(t, err)
	srv := newAdminMCPServer(m)

	desc := adminv1.AdminService_ServiceDesc
	require.NotEmpty(t, desc.Methods)
	for _, md := range desc.Methods {
		res := callAdminTool(t, srv, adminMCPToolName(md.MethodName), "")
		assert.True(t, res.IsError, "%s must answer a tool error while unavailable", md.MethodName)
	}
}

func TestAdminModule_RegisterMCP_WithoutOptionRegistersNothing(t *testing.T) {
	m, err := NewAdminModule(nilAdminHTTP, testAdminRoutes)
	require.NoError(t, err)
	srv := newAdminMCPServer(m)
	assert.Empty(t, srv.ListTools(), "admin tools registered without WithAdminGRPCService")
	assert.Empty(t, m.MCPToolPermissions())
}

func TestAdminModule_MCPToolPermissions_MatchRPCPermissions(t *testing.T) {
	m, err := NewAdminModule(nilAdminHTTP, testAdminRoutes,
		WithAdminGRPCService(func() adminv1.AdminServiceServer { return fakeAdminGRPC{} }))
	require.NoError(t, err)

	desc := adminv1.AdminService_ServiceDesc
	require.NotEmpty(t, desc.Methods)
	perms := m.MCPToolPermissions()
	assert.Len(t, perms, len(desc.Methods), "one permission per tool, no other key")
	for _, md := range desc.Methods {
		tool := adminMCPToolName(md.MethodName)
		got, ok := perms[tool]
		require.True(t, ok, "tool %q has no permission entry", tool)
		assert.NotEmpty(t, got, tool)
		assert.NotEqual(t, qrdbsdk.PermissionIdentityGated, got, tool)
		assert.Equal(t, qrdbsdk.Permission(adminRPCPermission(t, md.MethodName)), got, tool)
	}
}
