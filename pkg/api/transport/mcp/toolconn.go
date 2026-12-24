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

package mcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	"google.golang.org/grpc"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

// maxAppraiseRequestBytes is the size of the JSON-RPC request body the MCP
// listener reads.
const maxAppraiseRequestBytes = 4 << 20

// derivedToolNamer turns a gRPC full method name's "service/method" form
// into the MCP tool name go-qrdb v0.59 derives for it: every "." and "/"
// becomes "_" (xkms.v1.KeystoreService/GetKey ->
// xkms_v1_KeystoreService_GetKey).
var derivedToolNamer = strings.NewReplacer(".", "_", "/", "_")

var (
	toolRequestEncoder = protojson.MarshalOptions{}
	toolResultDecoder  = protojson.UnmarshalOptions{DiscardUnknown: true}

	// errStreamingUnsupported is returned by toolConn.NewStream: a derived
	// MCP tool is one request and one result.
	errStreamingUnsupported = errors.New("mcp: streaming RPCs have no MCP tool")
	// errNotProtoMessage is returned when Invoke is handed a request or
	// reply that is not a protobuf message.
	errNotProtoMessage = errors.New("mcp: request and reply must be protobuf messages")
	// errAppraiseRequestTooLarge refuses attestation evidence the MCP
	// listener would not read.
	errAppraiseRequestTooLarge = errors.New("mcp: attestation evidence is over the MCP request limit")
)

// checkAppraiseRequestSize refuses an appraise call whose JSON-RPC request
// cannot fit the listener's limit; params are the tool's arguments. JSON
// carries evidence in base64, so a list of about 3 MiB fills it. The size is
// that of the shortest request that carries the arguments.
func checkAppraiseRequestSize(tool string, params json.RawMessage) error {
	body, err := json.Marshal(map[string]any{
		"jsonrpc": "2.0", "id": 0, "method": "tools/call",
		"params": map[string]any{"name": tool, "arguments": params},
	})
	if err != nil {
		return err
	}
	if len(body) > maxAppraiseRequestBytes {
		return fmt.Errorf("%w: the request is at least %d bytes, the limit is %d bytes",
			errAppraiseRequestTooLarge, len(body), maxAppraiseRequestBytes)
	}
	return nil
}

// derivedToolName maps a gRPC full method name ("/xkms.v1.KeystoreService/GetKey")
// onto the MCP tool go-qrdb derives for that RPC.
func derivedToolName(fullMethod string) string {
	return derivedToolNamer.Replace(strings.TrimPrefix(fullMethod, "/"))
}

// toolConn is a grpc.ClientConnInterface whose unary calls are MCP tool
// calls: Invoke calls the tool go-qrdb derives from the RPC, with the
// request message in protojson as the tool's arguments, and decodes the
// tool's protojson text result into the reply. A tool error reaches the
// caller exactly as mcptool.Client classifies it (an *RPCError carrying the
// envelope's code), so a pb.KeystoreServiceClient built on a toolConn
// reports server refusals the way this transport always has.
type toolConn struct {
	core *mcptool.Client
}

var _ grpc.ClientConnInterface = (*toolConn)(nil)

// Invoke performs the unary RPC method as a call of its derived MCP tool.
func (c *toolConn) Invoke(ctx context.Context, method string, args, reply interface{}, _ ...grpc.CallOption) error {
	req, ok := args.(proto.Message)
	if !ok {
		return &MarshalError{Operation: "request", Err: errNotProtoMessage}
	}
	resp, ok := reply.(proto.Message)
	if !ok {
		return &UnmarshalError{Operation: "result", Err: errNotProtoMessage}
	}

	params, err := toolRequestEncoder.Marshal(req)
	if err != nil {
		return &MarshalError{Operation: "request", Err: err}
	}
	if method == pb.KeystoreService_AppraiseAttestationQuote_FullMethodName {
		if err := checkAppraiseRequestSize(derivedToolName(method), params); err != nil {
			return err
		}
	}

	var result json.RawMessage
	if err := c.core.CallTool(ctx, derivedToolName(method), params, &result); err != nil {
		return err
	}
	if len(result) == 0 {
		proto.Reset(resp)
		return nil
	}
	if err := toolResultDecoder.Unmarshal(result, resp); err != nil {
		return &UnmarshalError{Operation: "result", Err: err}
	}
	return nil
}

// NewStream refuses: KeystoreService has no streaming RPC, and go-qrdb
// derives no MCP tool for one.
func (c *toolConn) NewStream(context.Context, *grpc.StreamDesc, string, ...grpc.CallOption) (grpc.ClientStream, error) {
	return nil, errStreamingUnsupported
}
