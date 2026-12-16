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
	"encoding/json"
	"errors"
	"log/slog"
	"strings"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbv1 "github.com/jeremyhahn/go-qrdb/sdk/go/proto/qrdb/v1"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"
	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/descriptorpb"

	adminv1 "github.com/jeremyhahn/go-xkms/api/proto/admin/v1"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

// Compile-time check: the admin module declares its MCP tool permissions
// into the unified server's single MCP authorization path.
var _ qrdbserver.ModuleMCPToolPermissioner = (*AdminModule)(nil)

// adminMCPInternalError is the only text a caller sees for an admin RPC
// that failed with codes.Internal or codes.Unknown; the detail is logged.
const adminMCPInternalError = "internal error"

// adminMCPTool names the MCP tool of one AdminService RPC method.
func adminMCPTool(method string) string {
	return mcptool.ToolName("admin." + strings.ToLower(method[:1]) + method[1:])
}

// RegisterMCP registers one MCP tool per AdminService RPC on the unified
// server's shared mcp-go server. Each tool takes one optional
// "params_json" argument, the RPC's request message in protojson form, and
// answers the RPC's response message in protojson form.
//
// The tools are served by the same AdminServiceServer as RegisterGRPC,
// resolved on every call: until the server composes, every tool answers a
// tool error. qrdb's MCP middleware authorizes each tool call against the
// RPC permissions MCPToolPermissions declares, so the tool handler runs the
// RPC without a gRPC interceptor. Without WithAdminGRPCService nothing is
// registered.
func (m *AdminModule) RegisterMCP(srv *mcpserver.MCPServer) {
	if m.resolveGRPC == nil {
		return
	}
	desc := &adminv1.AdminService_ServiceDesc
	for i := range desc.Methods {
		md := desc.Methods[i]
		name := adminMCPTool(md.MethodName)
		tool := mcpgo.NewTool(name,
			mcpgo.WithDescription("xkms admin "+md.MethodName+" (AdminService RPC; params_json carries the request message in protojson form)"),
			mcpgo.WithString("params_json",
				mcpgo.Description("protojson-encoded request message for "+md.MethodName+"; omit for an empty request."),
			),
		)
		srv.AddTool(tool, m.adminMCPToolHandler(name, md))
	}
}

// MCPToolPermissions declares each admin tool's permission: the
// qrdb.v1.permission option of its AdminService RPC. Without
// WithAdminGRPCService no tool is registered and the map is empty.
func (m *AdminModule) MCPToolPermissions() map[string]qrdbsdk.Permission {
	perms := map[string]qrdbsdk.Permission{}
	if m.resolveGRPC == nil {
		return perms
	}
	svc := adminv1.File_api_proto_admin_proto.Services().ByName(
		protoreflect.Name("AdminService"))
	if svc == nil {
		return perms
	}
	for _, md := range adminv1.AdminService_ServiceDesc.Methods {
		method := svc.Methods().ByName(protoreflect.Name(md.MethodName))
		if method == nil {
			continue
		}
		opts, ok := method.Options().(*descriptorpb.MethodOptions)
		if !ok || opts == nil {
			continue
		}
		if perm, _ := proto.GetExtension(opts, qrdbv1.E_Permission).(string); perm != "" {
			perms[adminMCPTool(md.MethodName)] = qrdbsdk.Permission(perm)
		}
	}
	return perms
}

// errAdminMCPParams marks a params_json that does not fit the request
// message, so the handler can tell it from an RPC error.
var errAdminMCPParams = errors.New("params_json does not fit the request message")

// adminMCPToolHandler adapts one AdminService RPC to an mcp-go tool
// handler through the generated MethodDesc handler.
func (m *AdminModule) adminMCPToolHandler(tool string, md grpc.MethodDesc) mcpserver.ToolHandlerFunc {
	return func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		paramsJSON := mcpgo.ParseString(req, "params_json", "")
		if paramsJSON != "" && !json.Valid([]byte(paramsJSON)) {
			return codedToolResult(tool, qrdbsdk.MCPCodeInvalidArgument, "params_json is not valid JSON"), nil
		}
		svc, err := m.adminService()
		if err != nil {
			return adminMCPErrorResult(tool, err), nil
		}

		var decodeErr error
		dec := func(msg any) error {
			if paramsJSON == "" {
				return nil
			}
			pm, ok := msg.(proto.Message)
			if !ok {
				decodeErr = errAdminMCPParams
				return decodeErr
			}
			if err := protojson.Unmarshal([]byte(paramsJSON), pm); err != nil {
				decodeErr = errors.Join(errAdminMCPParams, err)
				return decodeErr
			}
			return nil
		}
		resp, err := md.Handler(svc, ctx, dec, nil)
		if decodeErr != nil {
			return codedToolResult(tool, qrdbsdk.MCPCodeInvalidArgument, decodeErr.Error()), nil
		}
		if err != nil {
			return adminMCPErrorResult(tool, err), nil
		}
		pm, ok := resp.(proto.Message)
		if !ok {
			return adminMCPErrorResult(tool, status.Error(codes.Internal, "response is not a protobuf message")), nil
		}
		out, err := protojson.Marshal(pm)
		if err != nil {
			return adminMCPErrorResult(tool, status.Error(codes.Internal, "response encoding failed: "+err.Error())), nil
		}
		return mcpgo.NewToolResultText(string(out)), nil
	}
}

// adminMCPErrorResult renders an RPC error as a coded tool error. An
// internal or unclassified fault answers a fixed text; its detail is only
// logged.
func adminMCPErrorResult(tool string, err error) *mcpgo.CallToolResult {
	st := status.Convert(err)
	code := st.Code()
	if code == codes.Internal || code == codes.Unknown {
		slog.Default().Error("admin MCP tool failed", "module", AdminModuleName, "tool", tool, "error", err)
		return codedToolResult(tool, wireCodeForGRPC(code), adminMCPInternalError)
	}
	return codedToolResult(tool, wireCodeForGRPC(code), st.Message())
}
