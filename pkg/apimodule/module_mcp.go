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

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"

	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
)

// MCPResolver returns the xkms MCP method surface backing the module's real
// MCP tools, or nil while the host is still composing it. It is a resolver
// for the same construction-order reason as ServiceResolver.
type MCPResolver func() *xkmsmcp.Server

// WithMCPServer wires the MCP surface resolver consumed by RegisterMCP.
// Without it the module registers no MCP tools.
func WithMCPServer(resolve MCPResolver) Option {
	return func(m *Module) {
		m.resolveMCP = resolve
	}
}

// RegisterMCP hand-registers the module's public xkms JSON-RPC methods as
// real MCP tools on the unified server's shared mcp-go server. Each tool
// takes one optional "params_json" argument -- the JSON-RPC params object,
// verbatim -- and returns the method's JSON result.
//
// go-qrdb v0.59 grants a permission only to the MCP tools it derives from a
// module's gRPC methods (one tool per KeystoreService RPC, named
// xkms_v1_KeystoreService_<Rpc>, authorized by the RPC's permission
// option). A hand-registered tool carries no permission and is refused
// unless the module declares it public through PublicMCPTools, so only the
// public methods are registered here; the protected methods are served by
// the derived tools.
//
// Dispatch late-binds through the resolver exactly like the gRPC and HTTP
// surfaces: until the MCP wiring composes, every tool answers a tool error.
func (m *Module) RegisterMCP(srv *mcpserver.MCPServer) {
	if m.resolveMCP == nil {
		return
	}

	for _, spec := range publicMCPSpecs() {
		tool := mcpgo.NewTool(spec.Tool,
			mcpgo.WithDescription("xkms "+spec.Method+" (public JSON-RPC parity tool; params_json carries the method's params object)"),
			mcpgo.WithString("params_json",
				mcpgo.Description("JSON-encoded params object for "+spec.Method+"; omit for methods without params."),
			),
		)
		srv.AddTool(tool, m.mcpToolHandler(spec))
	}
}

// PublicMCPTools declares the hand-registered tools go-qrdb's MCP tool
// registry admits without a permission: the public xkms methods publicMCPSpecs
// serves (health and algorithm discovery), which need no caller.
func (m *Module) PublicMCPTools() []string {
	if m.resolveMCP == nil {
		return nil
	}
	specs := publicMCPSpecs()
	names := make([]string, 0, len(specs))
	for _, spec := range specs {
		names = append(names, spec.Tool)
	}
	return names
}

// mcpUnservedPublicMethods are the public xkms methods the module does NOT
// serve as anonymous MCP tools: invitation redemption. Their REST routes
// (/api/v1/invites, pkg/api/rest/server.go) run behind the auth rate
// limiter, which an unauthenticated token-guessing caller has to pass, and
// go-qrdb v0.59's MCP host rate-limits only its own public verbs
// (publicverbs.Table, limitPublicTool), never a module's public tool. Served
// here they would carry the invitation token's checks without the limiter,
// so they stay off MCP; a newly provisioned account redeems over REST or
// gRPC.
var mcpUnservedPublicMethods = map[string]bool{
	"invite.get":         true,
	"invite.pivActivate": true,
}

// publicMCPSpecs returns the public methods of the xkms MCP surface the
// module serves anonymously: every public method but mcpUnservedPublicMethods.
func publicMCPSpecs() []xkmsmcp.MethodSpec {
	var out []xkmsmcp.MethodSpec
	for _, spec := range xkmsmcp.ModuleMethods() {
		if spec.Public && !mcpUnservedPublicMethods[spec.Method] {
			out = append(out, spec)
		}
	}
	return out
}

// mcpToolHandler adapts one JSON-RPC method to an mcp-go tool handler with
// lazy backend resolution.
func (m *Module) mcpToolHandler(spec xkmsmcp.MethodSpec) mcpserver.ToolHandlerFunc {
	return func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		m.wirePeerEvidenceCollector()
		backend := m.resolveMCP()
		if backend == nil {
			return mcpgo.NewToolResultError(
				"xkms mcp surface is not yet available (server still composing)"), nil
		}
		// An MCP-first request composes the host's authorizer, audit sink
		// and key-use sink as the gRPC and REST surfaces do: all are wired
		// before any MCP call runs, and until they are none does.
		if !m.composeHostStores() {
			return mcpgo.NewToolResultError(
				"xkms mcp surface is not yet available (the host's datastore is still starting)"), nil
		}

		paramsJSON := mcpgo.ParseString(req, "params_json", "")
		var params json.RawMessage
		if paramsJSON != "" {
			if !json.Valid([]byte(paramsJSON)) {
				return mcpgo.NewToolResultError("params_json is not valid JSON"), nil
			}
			params = json.RawMessage(paramsJSON)
		}

		result, err := backend.InvokeMethod(ctx, spec.Method, params)
		if err != nil {
			// ClientError renders the JSON-RPC code pkg/api/mcp's handlers
			// and gates already computed (a *KeyOpError; see
			// errors_keyops.go's mapKeyOpError and authz.go/tenant.go's gate
			// failures) together with the only text the caller may see: a
			// classified error keeps its message, while an unclassified
			// internal fault -- or an error nobody classified at all -- reads
			// xkmsmcp.ErrInternal, its detail having been logged by
			// InvokeMethod (go-xkms#1118).
			code, message := xkmsmcp.ClientError(err)
			return codedToolResult(spec.Tool, wireCodeForKeyOp(code), message), nil
		}
		out, err := json.Marshal(result)
		if err != nil {
			return mcpgo.NewToolResultError("result encoding failed: " + err.Error()), nil
		}
		return mcpgo.NewToolResultText(string(out)), nil
	}
}
