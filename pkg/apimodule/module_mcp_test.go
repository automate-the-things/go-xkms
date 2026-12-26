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
	"testing"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	xkmsmcp "github.com/jeremyhahn/go-xkms/pkg/api/mcp"
	"github.com/jeremyhahn/go-xkms/pkg/audit/audittest"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/backend/software"
	"github.com/jeremyhahn/go-xkms/pkg/storage"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/derivedmcp"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newMCPBackend builds a minimal xkms MCP server over an in-memory software
// backend, mirroring pkg/api/mcp's own test wiring.
func newMCPBackend(t *testing.T) *xkmsmcp.Server {
	t.Helper()
	xkms.Reset()
	t.Cleanup(xkms.Reset)

	backend, err := software.NewBackend(&software.Config{KeyStorage: storage.New()})
	require.NoError(t, err)
	ks, err := xkms.New(&xkms.BackendConfig{Backend: backend, CertStorage: storage.New()})
	require.NoError(t, err)
	require.NoError(t, xkms.Initialize(&xkms.ServiceConfig{
		KeyUseAudit:    audittest.Discard{},
		Backends:       map[string]xkms.Backend{"software": ks},
		DefaultBackend: "software",
	}))
	svc, err := xkms.Get()
	require.NoError(t, err)

	srv, err := xkmsmcp.NewServer(&xkmsmcp.Config{
		XKMSService:   svc,
		Authenticator: auth.NewNoOpAuthenticator(),
	})
	require.NoError(t, err)
	return srv
}

// initializedService resolves the service an MCP backend fixture
// initialized, nil before it did: the module serves no MCP call until it can
// compose that service's stores.
func initializedService() *xkms.XKMSService {
	svc, err := xkms.Get()
	if err != nil {
		return nil
	}
	return svc
}

// toolCallRequest builds a CallToolRequest carrying the given params_json.
func toolCallRequest(paramsJSON string) mcpgo.CallToolRequest {
	req := mcpgo.CallToolRequest{}
	if paramsJSON != "" {
		req.Params.Arguments = map[string]any{"params_json": paramsJSON}
	}
	return req
}

// registerAllMCPTools registers a tool for every xkms JSON-RPC method,
// public and protected, on srv through the module's real tool handler. The
// production RegisterMCP registers only the public methods (go-qrdb v0.59
// refuses a hand-registered tool that carries no permission); tests that
// drive a protected method through the handler use this instead.
func registerAllMCPTools(m *Module, srv *mcpserver.MCPServer) {
	for _, spec := range xkmsmcp.ModuleMethods() {
		srv.AddTool(mcpgo.NewTool(spec.Tool, mcpgo.WithString("params_json")), m.mcpToolHandler(spec))
	}
}

// registerServedMCPTools registers on srv the tools a go-qrdb v0.59 server
// serves for the module: the public tools of the real RegisterMCP, and one
// derived tool per KeystoreService RPC of the real RegisterGRPC
// (xkms_v1_KeystoreService_<Rpc>, the calls the CLI MCP transport makes).
// Round-trip tests use it so a client call that names a tool the server
// does not serve fails to route, as it would against xkmsd.
func registerServedMCPTools(m *Module, srv *mcpserver.MCPServer) {
	m.RegisterMCP(srv)
	derivedmcp.Register(srv, m.RegisterGRPC)
}

// TestRegisterMCP_RegistersOnlyPublicTools proves RegisterMCP registers
// exactly the public xkms methods, that PublicMCPTools declares the same
// names so go-qrdb's registry admits them, and that a module without a
// resolver registers and declares nothing.
func TestRegisterMCP_RegistersOnlyPublicTools(t *testing.T) {
	backend := newMCPBackend(t)

	m, err := NewModule(func() *xkms.XKMSService { return nil },
		WithMCPServer(func() *xkmsmcp.Server { return backend }))
	require.NoError(t, err)

	srv := mcpserver.NewMCPServer("test", "0.0.0", mcpserver.WithToolCapabilities(true))
	m.RegisterMCP(srv)

	var public []string
	for _, spec := range xkmsmcp.ModuleMethods() {
		if spec.Public && !mcpUnservedPublicMethods[spec.Method] {
			public = append(public, spec.Tool)
		}
	}
	require.NotEmpty(t, public, "test fixture assumption: the xkms surface has public methods")
	registered := make([]string, 0, len(srv.ListTools()))
	for name := range srv.ListTools() {
		registered = append(registered, name)
	}
	assert.ElementsMatch(t, public, registered)
	assert.ElementsMatch(t, public, m.PublicMCPTools())

	// Without a resolver: no-op.
	bare, err := NewModule(func() *xkms.XKMSService { return nil })
	require.NoError(t, err)
	bareSrv := mcpserver.NewMCPServer("bare", "0.0.0", mcpserver.WithToolCapabilities(true))
	bare.RegisterMCP(bareSrv)
	assert.Empty(t, bareSrv.ListTools())
	assert.Empty(t, bare.PublicMCPTools())
}

// TestPublicMCPTools_PinnedNames pins, by name, the only tools go-qrdb admits
// with no caller: health and algorithm discovery. A method newly registered
// public fails here, so no tool becomes anonymous through the flag alone.
func TestPublicMCPTools_PinnedNames(t *testing.T) {
	backend := newMCPBackend(t)
	m, err := NewModule(func() *xkms.XKMSService { return nil },
		WithMCPServer(func() *xkmsmcp.Server { return backend }))
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		"xkms_health",
		"xkms_algorithms",
	}, m.PublicMCPTools())
}

// TestRegisterMCP_InviteRedemptionNotPublic proves the invitation lookup and
// PIV activation, public JSON-RPC methods whose REST routes run behind the
// auth rate limiter, are neither registered nor declared public over MCP:
// go-qrdb's MCP host would serve a declared module tool anonymously with no
// rate limit, so the token checks would be all that stands in front of them.
func TestRegisterMCP_InviteRedemptionNotPublic(t *testing.T) {
	backend := newMCPBackend(t)
	m, err := NewModule(func() *xkms.XKMSService { return nil },
		WithMCPServer(func() *xkmsmcp.Server { return backend }))
	require.NoError(t, err)

	srv := mcpserver.NewMCPServer("test", "0.0.0", mcpserver.WithToolCapabilities(true))
	m.RegisterMCP(srv)
	tools := srv.ListTools()

	for _, method := range []string{"invite.get", "invite.pivActivate"} {
		spec, ok := moduleMethodSpec(method)
		require.True(t, ok, "test fixture assumption: %s is an xkms method", method)
		require.True(t, spec.Public, "test fixture assumption: %s is public on JSON-RPC", method)
		assert.NotContains(t, m.PublicMCPTools(), spec.Tool)
		assert.NotContains(t, tools, spec.Tool)
	}
}

// moduleMethodSpec returns the xkms MCP method spec for method.
func moduleMethodSpec(method string) (xkmsmcp.MethodSpec, bool) {
	for _, spec := range xkmsmcp.ModuleMethods() {
		if spec.Method == method {
			return spec, true
		}
	}
	return xkmsmcp.MethodSpec{}, false
}

// TestMCPToolHandler_LazyAndDispatch proves the tool handler answers a tool
// error while unresolved, dispatches a real method once resolved, and
// rejects invalid params JSON.
func TestMCPToolHandler_LazyAndDispatch(t *testing.T) {
	var backend *xkmsmcp.Server
	m, err := NewModule(initializedService,
		WithMCPServer(func() *xkmsmcp.Server { return backend }))
	require.NoError(t, err)

	spec := xkmsmcp.MethodSpec{Method: "health", Tool: "xkms_health"}
	handler := m.mcpToolHandler(spec)

	// Unresolved: tool error, not a protocol error.
	res, err := handler(context.Background(), toolCallRequest(""))
	require.NoError(t, err)
	require.True(t, res.IsError)

	// Resolved: dispatches the real method.
	backend = newMCPBackend(t)
	res, err = handler(context.Background(), toolCallRequest(""))
	require.NoError(t, err)
	assert.False(t, res.IsError)

	// Invalid params JSON: tool error.
	res, err = handler(context.Background(), toolCallRequest("{not-json"))
	require.NoError(t, err)
	assert.True(t, res.IsError)
}

// TestMCPToolHandler_GapMethods_RoundTrip proves the go-xkms#773 PIN,
// custodian, tenant, and non-ECDH deriveKey methods reach InvokeMethod
// through the real mcp-go tool-call boundary (ToolName translation, tool
// registration, and params_json plumbing), one representative per group.
// None of the backing sub-systems (PIN backend, custodian client, tenant
// service) are composed on this fixture, so every call answers the
// not-configured tool error rather than success; what this proves is that
// dispatch reaches the handler at all, which is exactly the gap #773 found
// (the method was previously "method not found" -- unreachable, not merely
// unconfigured).
func TestMCPToolHandler_GapMethods_RoundTrip(t *testing.T) {
	backend := newMCPBackend(t)
	m, err := NewModule(initializedService,
		WithMCPServer(func() *xkmsmcp.Server { return backend }))
	require.NoError(t, err)

	for _, method := range []string{
		"xkms.getLockoutStatus",
		"xkms.listTenants",
		"xkms.deriveKey",
	} {
		t.Run(method, func(t *testing.T) {
			spec := xkmsmcp.MethodSpec{Method: method, Tool: xkmsmcp.ToolName(method)}
			handler := m.mcpToolHandler(spec)

			res, err := handler(context.Background(), toolCallRequest(""))

			require.NoError(t, err, "the tool call itself must not fail transport-level")
			require.True(t, res.IsError, "no sub-system is composed on this fixture")
			require.NotEmpty(t, res.Content)
			text, ok := mcpgo.AsTextContent(res.Content[0])
			require.True(t, ok)
			assert.NotContains(t, text.Text, "method not found",
				"the method must be dispatchable, not merely reported as unknown")
		})
	}
}
