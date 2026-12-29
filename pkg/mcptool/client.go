// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.
//
// go-xkms is dual-licensed:
//
//  1. GNU Affero General Public License v3.0 (AGPL-3.0)
//     See LICENSE file or visit https://www.gnu.org/licenses/agpl-3.0.html
//
//  2. Commercial License
//     Contact licensing@automatethethings.com for commercial licensing options.

// Package mcptool provides the transport-agnostic machinery for talking to
// the unified qrdb MCP server's Streamable HTTP "tools/call" surface:
// connection setup (including mTLS and SPKI-pinned TLS), the MCP protocol
// handshake, marshaling a params/result pair through one MCP tool call per
// method, and decoding a failing call's go-qrdb qrdbsdk.MCPErrorEnvelope.
//
// It exists as its own leaf package, with no dependency on pkg/api/mcp's
// dispatch core or its xkms-specific error taxonomy, so that every client in
// this module can build on the same session and tool-call code without risk
// of an import cycle. That risk is not hypothetical: pkg/api/mcp's Server
// holds an sdk/go/client/ssh.Client for its SSH sub-system
// (Config.SSHClient), so a client package that both (a) is reachable from
// sdk/go/client/ssh and (b) depends on pkg/api/mcp would cycle back through
// it. pkg/api/transport/mcp (the REST-style xkms SDK transport) and
// sdk/go/client/ssh's MCP client both build on this package instead of
// keeping their own copy of the connection and tool-call code.
//
// # Error classification is envelope-only
//
// A failing tool call is classified from go-qrdb's qrdbsdk.MCPErrorEnvelope in the
// result's StructuredContent (see qrdbsdk.DecodeMCPErrorPayload) and from nothing
// else. go-qrdb#438 deleted the fail-open pattern of guessing a
// classification from the failure's prose; this package does not bring it
// back. A result with no envelope is reported as *EnvelopeMissingError, a
// protocol error, never degraded into a guess.
//
// RPCError.WireCode carries go-qrdb's raw classification untranslated;
// RPCError.Code carries a caller-specific numeric code translated from it by
// an optional ErrorClassifier (see WithErrorClassifier), for callers that
// need parity with a legacy vocabulary (pkg/api/transport/mcp's xkms
// JSON-RPC codes). A Client with no classifier leaves Code at 0 and expects
// callers to branch on WireCode instead.
package mcptool

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"strings"

	"github.com/mark3labs/mcp-go/mcp"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/trust/bootstrap"
)

// endpointPath is the Streamable HTTP path the unified qrdb MCP server
// mounts its tool surface under.
const endpointPath = "/mcp"

// clientName and clientVersion identify this module's clients to the MCP
// server during the "initialize" handshake.
const (
	clientName    = "go-xkms-sdk"
	clientVersion = "1.0.0"
)

// ToolName maps a JSON-RPC-style method name onto its MCP tool name: dots
// become underscores and the name is prefixed with "xkms_" unless the
// method already carries the xkms namespace. This is the single canonical
// implementation of the xkms tool-naming convention; pkg/api/mcp.ToolName
// delegates to it rather than keeping a second copy.
func ToolName(method string) string {
	name := strings.ReplaceAll(method, ".", "_")
	if !strings.HasPrefix(name, "xkms_") {
		name = "xkms_" + name
	}
	return name
}

var (
	// ErrNotConnected is returned when a Call or Healthy is attempted on a
	// Client that has not completed Connect.
	ErrNotConnected = errors.New("mcptool: client not connected")

	// ErrConnectionFailed is returned when Connect fails to establish or
	// negotiate the MCP session.
	ErrConnectionFailed = errors.New("mcptool: connection failed")
)

// RPCError is a typed error for a failed MCP tool call whose result carried
// go-qrdb's qrdbsdk.MCPErrorEnvelope in its StructuredContent. WireCode is the
// envelope's raw classification (go-qrdb's shared 17-code vocabulary), never
// guessed from prose; Code is WireCode translated onto a caller-specific
// numeric vocabulary via an optional ErrorClassifier, or 0 when the Client
// carries none. Message is the envelope's message.
type RPCError struct {
	Code     int
	WireCode qrdbsdk.MCPCode
	Message  string
}

// Error implements the error interface.
func (e *RPCError) Error() string {
	return fmt.Sprintf("rpc error %d (%s): %s", e.Code, e.WireCode, e.Message)
}

// EnvelopeMissingError is returned when an MCP tool call fails but its
// result carries no go-qrdb qrdbsdk.MCPErrorEnvelope in StructuredContent. A
// server built on pkg/apimodule/module_mcp.go's codedToolResult stamps one
// onto every failing xkms tool result, so a missing envelope means the
// response did not come from that contract; it is reported as a protocol
// error rather than degraded into a guess parsed from text
// (go-qrdb#438, go-xkms#797).
type EnvelopeMissingError struct {
	Tool    string
	Message string
}

// Error implements the error interface.
func (e *EnvelopeMissingError) Error() string {
	return fmt.Sprintf("mcp: tool %s failed with no error envelope: %s", e.Tool, e.Message)
}

// MarshalError is a typed error for JSON marshaling failures.
type MarshalError struct {
	Operation string
	Err       error
}

// Error implements the error interface.
func (e *MarshalError) Error() string {
	return fmt.Sprintf("failed to marshal %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *MarshalError) Unwrap() error { return e.Err }

// UnmarshalError is a typed error for JSON unmarshaling failures.
type UnmarshalError struct {
	Operation string
	Err       error
}

// Error implements the error interface.
func (e *UnmarshalError) Error() string {
	return fmt.Sprintf("failed to unmarshal %s: %v", e.Operation, e.Err)
}

// Unwrap returns the underlying error.
func (e *UnmarshalError) Unwrap() error { return e.Err }

// ReceiveError is a typed error for MCP tool-call failures that never
// produced a usable result: a transport/network failure, a protocol-level
// JSON-RPC error on the "tools/call" request itself (e.g. an unknown tool
// name), or any other failure CallTool reports before a CallToolResult is
// available.
type ReceiveError struct {
	Err error
}

// Error implements the error interface.
func (e *ReceiveError) Error() string {
	return fmt.Sprintf("failed to receive response: %v", e.Err)
}

// Unwrap returns the underlying error.
func (e *ReceiveError) Unwrap() error { return e.Err }

// TLSSetupError is a typed error for TLS configuration failures.
type TLSSetupError struct {
	Detail string
	Err    error
}

// Error implements the error interface.
func (e *TLSSetupError) Error() string {
	if e.Err != nil {
		return fmt.Sprintf("TLS setup: %s: %v", e.Detail, e.Err)
	}
	return fmt.Sprintf("TLS setup: %s", e.Detail)
}

// Unwrap returns the underlying error.
func (e *TLSSetupError) Unwrap() error { return e.Err }

// ErrorClassifier turns go-qrdb's qrdbsdk.MCPCode into a caller-specific numeric
// code (pkg/api/transport/mcp's xkms JSON-RPC vocabulary, via its
// wireCodeToRPCCode table). A Client without a classifier leaves RPCError.Code
// at 0; callers should branch on RPCError.WireCode instead in that case.
type ErrorClassifier func(code qrdbsdk.MCPCode) int

// ClientOption configures a Client at construction.
type ClientOption func(*Client)

// WithErrorClassifier sets the Client's ErrorClassifier.
func WithErrorClassifier(classify ErrorClassifier) ClientOption {
	return func(c *Client) { c.classify = classify }
}

// Client is a session against the unified qrdb MCP server's Streamable HTTP
// tool-call surface. It owns the underlying Session and the connection state;
// Call and CallTool are the request paths once Connect succeeds.
type Client struct {
	config    *transport.Config
	client    Session
	connected bool
	classify  ErrorClassifier
}

// Session is the MCP session a Client calls tools on. Connect builds one on
// this package's own streamable HTTP transport; NewClientWithSession takes
// one from the caller. A Client reads every result CallTool returns as the
// outcome of a finished call, so the session Connect builds returns an error
// for a result type that asks for more input or that it does not know.
type Session interface {
	CallTool(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error)
	Close() error
}

// NewClient constructs a Client for cfg. cfg must be non-nil; callers apply
// transport.Option values to a transport.DefaultConfig() (or their own
// config) before calling NewClient, exactly as pkg/api/transport/mcp.New
// does today.
func NewClient(cfg *transport.Config, opts ...ClientOption) *Client {
	c := &Client{config: cfg}
	for _, opt := range opts {
		opt(c)
	}
	return c
}

// NewClientWithSession wraps session, whose MCP handshake the caller has
// already run, as a Client in the connected state, skipping Connect's HTTP
// dial and handshake. Any Session will do; an in-process test passes mcp-go's
// in-process client, which satisfies the interface. Close closes the session.
// This is a deliberate escape hatch for tests, not a general constructor:
// production callers use NewClient and Connect. The refusal of an oversized
// attestation appraisal before it is sent (see CallTool) belongs to the
// transport Connect builds, so a supplied session may not have it.
func NewClientWithSession(cfg *transport.Config, session Session, opts ...ClientOption) *Client {
	c := NewClient(cfg, opts...)
	c.client = session
	c.connected = true
	return c
}

// Connect establishes an MCP Streamable HTTP session: it builds the mTLS
// HTTP client, starts the Streamable HTTP transport, and negotiates the MCP
// protocol version with Initialize. It does not perform an application-level
// health check; callers that want one (e.g. Transport.Connect's "xkms_health"
// tool call) issue it themselves once Connect returns successfully. A failed
// handshake matches both ErrConnectionFailed and its cause, for example
// ErrRedirectRefused, with errors.Is.
func (c *Client) Connect(ctx context.Context) error {
	addr := c.config.Address
	addr = strings.TrimPrefix(addr, "https://")
	addr = strings.TrimPrefix(addr, "http://")
	addr = strings.TrimSuffix(addr, "/")

	var tlsConfig *tls.Config
	scheme := "http://"
	if c.config.TLSEnabled {
		cfg, err := c.buildTLSConfig()
		if err != nil {
			return err
		}
		tlsConfig = cfg
		scheme = "https://"
	}
	baseURL := scheme + addr + endpointPath

	// Our own streamable HTTP transport and session, not mcp-go's: the
	// transport never follows a redirect, so a Location header cannot send
	// the request or the bearer token to another origin, and no call goes
	// through mcp-go's client.Client, whose transport interface can resolve
	// to the vulnerable transport.StreamableHTTP (GO-2026-6911).
	httpTransport := newStreamableHTTP(baseURL, &http.Transport{TLSClientConfig: tlsConfig}, c.requestHeaders())
	session := newStreamSession(httpTransport, mcp.Implementation{Name: clientName, Version: clientVersion})

	if err := openSession(ctx, session); err != nil {
		return err
	}

	c.client = session
	c.connected = true
	return nil
}

// handshaker is a session whose MCP handshake has not run yet. Connect passes
// a *streamSession.
type handshaker interface {
	initialize(ctx context.Context, preferred string) error
	Close() error
}

// openSession negotiates the MCP protocol version on session. Its error
// matches ErrConnectionFailed and the cause; a failed negotiation closes
// session, and an error of that close is matched too.
func openSession(ctx context.Context, session handshaker) error {
	if initErr := session.initialize(ctx, mcp.LATEST_PROTOCOL_VERSION); initErr != nil {
		if closeErr := session.Close(); closeErr != nil {
			return fmt.Errorf("%w: initialize failed: %w (close error: %w)", ErrConnectionFailed, initErr, closeErr)
		}
		return fmt.Errorf("%w: initialize failed: %w", ErrConnectionFailed, initErr)
	}
	return nil
}

// requestHeaders returns the HTTP headers every MCP request carries: the
// configured extra headers, and the JWT (transport.WithJWTToken) as a bearer
// Authorization header.
func (c *Client) requestHeaders() map[string]string {
	headers := make(map[string]string, len(c.config.Headers)+1)
	for k, v := range c.config.Headers {
		headers[k] = v
	}
	if c.config.JWTToken != "" {
		headers["Authorization"] = "Bearer " + c.config.JWTToken
	}
	return headers
}

// buildTLSConfig constructs the TLS configuration from the client's
// transport.Config.
func (c *Client) buildTLSConfig() (*tls.Config, error) {
	if c.config.TLSConfig != nil {
		return c.config.TLSConfig, nil
	}

	tlsConfig := &tls.Config{
		MinVersion: tls.VersionTLS13,
	}

	if c.config.TLSCAFile != "" {
		caCert, err := os.ReadFile(c.config.TLSCAFile)
		if err != nil {
			return nil, &TLSSetupError{Detail: "failed to read CA certificate", Err: err}
		}
		caCertPool := x509.NewCertPool()
		if !caCertPool.AppendCertsFromPEM(caCert) {
			return nil, &TLSSetupError{Detail: "failed to parse CA certificate"}
		}
		tlsConfig.RootCAs = caCertPool
	}

	if c.config.TLSCertFile != "" && c.config.TLSKeyFile != "" {
		cert, err := tls.LoadX509KeyPair(c.config.TLSCertFile, c.config.TLSKeyFile)
		if err != nil {
			return nil, &TLSSetupError{Detail: "failed to load client certificate", Err: err}
		}
		tlsConfig.Certificates = []tls.Certificate{cert}
	}

	if c.config.SPKIPin != "" {
		tlsConfig = bootstrap.PinTLSConfig(tlsConfig, c.config.SPKIPin)
	}

	return tlsConfig, nil
}

// Close closes the MCP session. It is safe to call on a Client that never
// connected, and on a nil *Client (a zero-value Transport embeds a nil
// core; see pkg/api/transport/mcp's not-connected coverage tests).
func (c *Client) Close() error {
	if c == nil {
		return nil
	}
	c.connected = false
	if c.client != nil {
		return c.client.Close()
	}
	return nil
}

// Conn returns the Session the Client calls tools on: the one Connect built
// on this package's streamable HTTP transport, or the one passed to
// NewClientWithSession. It is nil for a nil or never-connected *Client. After
// Close it still returns the closed Session; IsConnected reports whether the
// Client can be used.
func (c *Client) Conn() Session {
	if c == nil {
		return nil
	}
	return c.client
}

// IsConnected returns whether Connect has completed successfully and Close
// has not since been called. It is nil-receiver-safe for the same reason
// Close is.
func (c *Client) IsConnected() bool {
	return c != nil && c.connected
}

// Config returns the Client's transport configuration, or nil for a nil
// *Client.
func (c *Client) Config() *transport.Config {
	if c == nil {
		return nil
	}
	return c.config
}

// Call invokes method as an MCP tool call. params, when non-nil, is
// marshaled to JSON and passed as the tool's single "params_json" string
// argument. On success, the tool's first text content item is unmarshaled
// into result (when result is non-nil); a tool-level failure (IsError=true)
// is classified from its go-qrdb qrdbsdk.MCPErrorEnvelope into an *RPCError, or
// into an *EnvelopeMissingError when the result carries no envelope, and any
// failure to complete the tool call at all becomes a *ReceiveError.
func (c *Client) Call(ctx context.Context, method string, params, result interface{}) error {
	if !c.IsConnected() {
		return ErrNotConnected
	}

	args := map[string]any{}
	if params != nil {
		data, err := json.Marshal(params)
		if err != nil {
			return &MarshalError{Operation: "request params", Err: err}
		}
		args["params_json"] = string(data)
	}
	return c.callTool(ctx, ToolName(method), args, result)
}

// CallTool invokes the MCP tool named tool exactly as given -- no "xkms_"
// prefix and no "params_json" wrapper -- with args, a JSON object, as the
// tool's arguments. It is the call shape of the tools go-qrdb derives from
// a module's gRPC methods (for example
// trustedca_admin_v1_AdminService_GetStatus), whose arguments are the RPC's
// request message in protojson form. An empty args sends no arguments.
// Results and errors are handled exactly as in Call. On a session made by
// Connect, an attestation appraisal whose JSON-RPC request is over the MCP
// listener's limit is not sent: the *ReceiveError then matches
// *http.MaxBytesError. A session given to NewClientWithSession may use a
// transport without that check.
func (c *Client) CallTool(ctx context.Context, tool string, args json.RawMessage, result interface{}) error {
	if !c.IsConnected() {
		return ErrNotConnected
	}

	toolArgs := map[string]any{}
	if len(args) > 0 {
		if err := json.Unmarshal(args, &toolArgs); err != nil {
			return &MarshalError{Operation: "tool arguments", Err: err}
		}
	}
	return c.callTool(ctx, tool, toolArgs, result)
}

// callTool runs one tool call and decodes its result for Call and CallTool.
func (c *Client) callTool(ctx context.Context, toolName string, args map[string]any, result interface{}) error {
	toolResult, err := c.client.CallTool(withBodyLimit(ctx, toolName), mcp.CallToolRequest{
		Params: mcp.CallToolParams{
			Name:      toolName,
			Arguments: args,
		},
	})
	if err != nil {
		return &ReceiveError{Err: err}
	}

	if toolResult.IsError {
		return c.newToolError(toolName, toolResult)
	}

	if result == nil || len(toolResult.Content) == 0 {
		return nil
	}

	text, ok := mcp.AsTextContent(toolResult.Content[0])
	if !ok {
		return &UnmarshalError{Operation: "result", Err: errors.New("tool result content is not text")}
	}
	if text.Text == "" {
		return nil
	}
	if err := json.Unmarshal([]byte(text.Text), result); err != nil {
		return &UnmarshalError{Operation: "result", Err: err}
	}

	return nil
}

// newToolError converts a tool-level MCP error result (IsError=true) into a
// typed error: a result carrying go-qrdb's qrdbsdk.MCPErrorEnvelope in its
// StructuredContent becomes an *RPCError classified by CODE, via c.classify
// when set; a result with no envelope becomes an *EnvelopeMissingError. There
// is no text-based fallback classification (go-qrdb#438, go-xkms#797) --
// "Don't invent a text channel."
func (c *Client) newToolError(tool string, result *mcp.CallToolResult) error {
	payload, ok := qrdbsdk.DecodeMCPErrorPayload(result.StructuredContent)
	if !ok {
		return &EnvelopeMissingError{Tool: tool, Message: extractToolErrorText(result)}
	}

	var code int
	if c.classify != nil {
		code = c.classify(payload.Code)
	}
	return &RPCError{Code: code, WireCode: payload.Code, Message: payload.Message}
}

// extractToolErrorText returns the first text content item's text from a
// failing tool result, or a fallback when the result carries no content at
// all.
func extractToolErrorText(result *mcp.CallToolResult) string {
	if len(result.Content) > 0 {
		if text, ok := mcp.AsTextContent(result.Content[0]); ok && text.Text != "" {
			return text.Text
		}
	}
	return "tool call failed"
}
