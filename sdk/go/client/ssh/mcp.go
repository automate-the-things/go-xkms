// Copyright (c) 2025 Jeremy Hahn
// Copyright (c) 2025 Automate The Things, LLC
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

// MCP (Model Context Protocol) transport for the SSH SDK client.
//
// NewMCP dials the unified qrdb MCP server's Streamable HTTP endpoint and
// returns a Client that calls the KeystoreService SSH RPCs through the MCP
// tools go-qrdb derives from them (xkms_v1_KeystoreService_SSHSign, ...).
// The sub-clients are the gRPC transport's own (grpc.go): mcpConn, a
// grpc.ClientConnInterface, carries each unary call as one tool call. So a
// request reaches the same server handler over MCP as over gRPC, and the
// checks gRPC makes on the client (host-key and authorized-key Verify, the
// owner rule of AuthorizedKeys.Get, Emit) are made here the same way.
//
// pkg/mcptool.Client owns the connection, TLS/mTLS setup, protocol
// handshake, tool-call framing and MCP error envelope decoding. This package
// builds on pkg/mcptool rather than on pkg/api/transport/mcp because the
// latter imports pkg/api/mcp, whose Server holds an sdk/go/client/ssh.Client.
//
// # Error classification
//
// A failed call is a *ProtocolError naming the tool, with this package's
// typed error (*NotFoundError, *DuplicateError, *InvalidRequestError,
// *NotImplementedError, *AuthError, *ServerError) in its chain, rebuilt from
// the envelope's wire code by classifyMCPError. The envelope carries only a
// code and a message, so Resource is empty. A host-key mismatch is found by
// the client-side Verify and is a complete *MismatchError.
//
// Session.Dial is supported: it resolves the signing and host-key-
// verification RPCs over MCP, then dials the target SSH host directly from
// this process. Console is not supported over this transport: an interactive
// console needs a stateful bidirectional byte stream that MCP tool calls do
// not model.
package ssh

import (
	"context"
	"crypto/tls"
	"encoding/json"
	"errors"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	apitransport "github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

// MCPOptions configures the MCP transport Client. Only Addr is required;
// all other fields are optional.
type MCPOptions struct {
	// Addr is the host:port of the unified qrdb MCP server's Streamable
	// HTTP endpoint (e.g. "xkms.example.com:9444"). Required.
	Addr string

	// TLSConfig enables TLS when non-nil. nil means plain HTTP (not
	// recommended for production deployments).
	TLSConfig *tls.Config

	// AuthToken is a bearer token presented on every request. Optional.
	AuthToken string
}

// NewMCP constructs an MCP SSH Client, connects to Addr (negotiating the
// MCP protocol version and confirming the session with a health-check tool
// call), and returns the connected client. The caller must call Close() to
// release the underlying HTTP transport.
//
// Returns *NilInputError when Addr is empty.
func NewMCP(opts MCPOptions) (Client, error) {
	return newMCPContext(context.Background(), opts)
}

// newMCPContext is NewMCP with the session initialisation and the
// post-connect health probe bound by ctx: a server that accepts the
// connection and never answers fails the constructor when ctx ends.
func newMCPContext(ctx context.Context, opts MCPOptions) (Client, error) {
	if opts.Addr == "" {
		return nil, &NilInputError{Field: "Addr"}
	}

	cfg := apitransport.DefaultConfig()
	cfgOpts := []apitransport.Option{apitransport.WithAddress(opts.Addr)}
	if opts.TLSConfig != nil {
		cfgOpts = append(cfgOpts, apitransport.WithTLSConfig(opts.TLSConfig))
	}
	if opts.AuthToken != "" {
		cfgOpts = append(cfgOpts, apitransport.WithJWTToken(opts.AuthToken))
	}
	if err := apitransport.ApplyOptions(cfg, cfgOpts...); err != nil {
		return nil, &ProtocolError{Message: "configure mcp transport", Err: err}
	}

	client := mcptool.NewClient(cfg)
	if connErr := client.Connect(ctx); connErr != nil {
		return nil, &ProtocolError{Message: "connect " + opts.Addr, Err: connErr}
	}

	// Confirm the session is usable before handing it to the caller, the
	// same guarantee the retired TCP transport gave with its post-dial
	// health probe.
	if err := client.Call(ctx, "health", nil, nil); err != nil {
		// The cleanup shares the caller's setup budget: a stalled
		// session DELETE must not hold the caller past its deadline.
		return nil, errors.Join(&ProtocolError{Message: "health check after connect", Err: err}, closeWithin(ctx, client.Close))
	}

	return &mcpClient{
		client: client,
		svc:    pb.NewKeystoreServiceClient(&mcpConn{client: client}),
	}, nil
}

// closeWithin runs close and returns its error, or ctx's error once ctx is
// done first. The close keeps running in its goroutine until it finishes on
// its own bounded timeout; the caller just stops waiting for it.
func closeWithin(ctx context.Context, close func() error) error {
	done := make(chan error, 1)
	go func() { done <- close() }()
	select {
	case err := <-done:
		return err
	case <-ctx.Done():
		return ctx.Err()
	}
}

// ----------------------------------------------------------------------------
// mcpClient — top-level Client.
// ----------------------------------------------------------------------------

// mcpClient is the MCP-transport SSH Client: the gRPC sub-clients over an
// mcpConn, and the pkg/mcptool.Client that owns the Streamable HTTP session.
type mcpClient struct {
	client *mcptool.Client
	svc    pb.KeystoreServiceClient
}

func (c *mcpClient) Keys() KeysClient             { return &grpcKeysClient{svc: c.svc} }
func (c *mcpClient) KnownHosts() KnownHostsClient { return &grpcKnownHostsClient{svc: c.svc} }
func (c *mcpClient) AuthorizedKeys() AuthorizedKeysClient {
	return &grpcAuthorizedKeysClient{svc: c.svc}
}
func (c *mcpClient) Session() SessionClient { return &grpcSessionClient{svc: c.svc} }

// Console is unsupported over MCP: a tool call cannot carry an interactive
// byte stream.
func (c *mcpClient) Console(_ context.Context, _ ConsoleConnectRequest, _ ConsoleConfig) (ConsoleSession, error) {
	return nil, &ConsoleUnsupportedError{Transport: "mcp"}
}

func (c *mcpClient) Close() error {
	return c.client.Close()
}

// ----------------------------------------------------------------------------
// mcpConn — KeystoreService RPCs as derived MCP tool calls.
// ----------------------------------------------------------------------------

var (
	// derivedToolNamer turns "service/method" into the tool name go-qrdb
	// derives for that RPC: every "." and "/" becomes "_".
	derivedToolNamer = strings.NewReplacer(".", "_", "/", "_")

	// toolResultDecoder ignores fields a later server added.
	toolResultDecoder = protojson.UnmarshalOptions{DiscardUnknown: true}

	// errMCPStreamingUnsupported is returned by mcpConn.NewStream: a derived
	// tool is one request and one result.
	errMCPStreamingUnsupported = errors.New("streaming RPCs have no MCP tool")
	// errMCPNotProtoMessage is returned when Invoke is handed a request or
	// reply that is not a protobuf message.
	errMCPNotProtoMessage = errors.New("request and reply must be protobuf messages")
)

// mcpConn is a grpc.ClientConnInterface whose unary calls are calls of the
// MCP tool go-qrdb derives from the RPC: the request message in protojson is
// the tool's arguments, its protojson text result is the reply. Every
// failure is a *ProtocolError naming the tool, which mapGRPCError hands to
// the caller unchanged.
type mcpConn struct {
	client *mcptool.Client
}

// Invoke performs the unary RPC method as a call of its derived MCP tool.
func (c *mcpConn) Invoke(ctx context.Context, method string, args, reply any, _ ...grpc.CallOption) error {
	tool := derivedToolNamer.Replace(strings.TrimPrefix(method, "/"))
	req, ok := args.(proto.Message)
	if !ok {
		return &ProtocolError{Message: tool, Err: &mcptool.MarshalError{Operation: "request", Err: errMCPNotProtoMessage}}
	}
	resp, ok := reply.(proto.Message)
	if !ok {
		return &ProtocolError{Message: tool, Err: &mcptool.UnmarshalError{Operation: "result", Err: errMCPNotProtoMessage}}
	}
	params, err := protojson.Marshal(req)
	if err != nil {
		return &ProtocolError{Message: tool, Err: &mcptool.MarshalError{Operation: "request", Err: err}}
	}

	var result json.RawMessage
	if err := c.client.CallTool(ctx, tool, params, &result); err != nil {
		return &ProtocolError{Message: tool, Err: classifyMCPError(err)}
	}
	if len(result) == 0 {
		proto.Reset(resp)
		return nil
	}
	if err := toolResultDecoder.Unmarshal(result, resp); err != nil {
		return &ProtocolError{Message: tool, Err: &mcptool.UnmarshalError{Operation: "result", Err: err}}
	}
	return nil
}

// NewStream refuses: KeystoreService has no streaming RPC, and go-qrdb
// derives no MCP tool for one.
func (c *mcpConn) NewStream(_ context.Context, _ *grpc.StreamDesc, method string, _ ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, &ProtocolError{Message: method, Err: errMCPStreamingUnsupported}
}

// classifyMCPError rebuilds this package's typed errors from a
// *mcptool.RPCError's WireCode, the MCP form of the RPC's gRPC status code.
// A non-*RPCError failure, or an *RPCError whose WireCode this switch does
// not name, is returned unchanged.
func classifyMCPError(err error) error {
	var rpcErr *mcptool.RPCError
	if !errors.As(err, &rpcErr) {
		return err
	}
	switch rpcErr.WireCode {
	case qrdbsdk.MCPCodeUnauthenticated:
		return &AuthError{StatusCode: 401, Message: rpcErr.Message}
	case qrdbsdk.MCPCodePermissionDenied:
		return &AuthError{StatusCode: 403, Message: rpcErr.Message}
	case qrdbsdk.MCPCodeUnimplemented:
		return &NotImplementedError{Transport: "mcp", Op: rpcErr.Message}
	case qrdbsdk.MCPCodeUnavailable:
		return &ServerError{StatusCode: 503, Message: rpcErr.Message}
	case qrdbsdk.MCPCodeFailedPrecondition:
		// As over gRPC: a capability the server lacks, never a host-key
		// mismatch, which Verify finds on the client.
		return &ServerError{Message: rpcErr.Message}
	case qrdbsdk.MCPCodeNotFound:
		return &NotFoundError{Message: rpcErr.Message}
	case qrdbsdk.MCPCodeAlreadyExists:
		return &DuplicateError{Message: rpcErr.Message}
	case qrdbsdk.MCPCodeInvalidArgument:
		return &InvalidRequestError{Message: rpcErr.Message}
	default:
		return err
	}
}

var (
	_ Client                   = (*mcpClient)(nil)
	_ grpc.ClientConnInterface = (*mcpConn)(nil)
)
