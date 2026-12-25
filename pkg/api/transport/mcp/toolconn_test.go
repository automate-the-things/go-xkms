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
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	mcpclient "github.com/mark3labs/mcp-go/client"
	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/mcptool"
)

// connectToolConn serves srv over mcp-go's in-process transport and returns
// a toolConn on a connected mcptool.Client with this package's classifier.
func connectToolConn(t *testing.T, srv *mcpserver.MCPServer) *toolConn {
	t.Helper()
	client, err := mcpclient.NewInProcessClient(srv)
	require.NoError(t, err)
	t.Cleanup(func() { _ = client.Close() })

	ctx := context.Background()
	require.NoError(t, client.Start(ctx))
	initReq := mcpgo.InitializeRequest{}
	initReq.Params.ProtocolVersion = mcpgo.LATEST_PROTOCOL_VERSION
	initReq.Params.ClientInfo = mcpgo.Implementation{Name: "toolconn-test", Version: "1.0.0"}
	_, err = client.Initialize(ctx, initReq)
	require.NoError(t, err)

	return &toolConn{core: mcptool.NewClientWithSession(nil, client, mcptool.WithErrorClassifier(classifyWireCode))}
}

func TestDerivedToolName(t *testing.T) {
	assert.Equal(t, "xkms_v1_KeystoreService_GetKey", derivedToolName(pb.KeystoreService_GetKey_FullMethodName))
	assert.Equal(t, "xkms_v1_KeystoreService_Health", derivedToolName("/xkms.v1.KeystoreService/Health"))
}

// TestToolConn_CallsTheDerivedToolWithProtojson proves Invoke calls the
// tool go-qrdb derives from the RPC, sends the request message as the
// tool's protojson arguments, and decodes the protojson result.
func TestToolConn_CallsTheDerivedToolWithProtojson(t *testing.T) {
	srv := mcpserver.NewMCPServer("toolconn-test", "1.0.0", mcpserver.WithToolCapabilities(true))
	var gotArgs map[string]any
	srv.AddTool(mcpgo.Tool{Name: "xkms_v1_KeystoreService_GetKey"}, func(_ context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		gotArgs = req.GetArguments()
		out, _ := json.Marshal(map[string]any{
			"key":                    map[string]any{"keyId": gotArgs["keyId"], "keySize": 2048},
			"publicKeyPem":           "PEM",
			"aFieldFromALaterServer": true,
		})
		return mcpgo.NewToolResultText(string(out)), nil
	})
	conn := connectToolConn(t, srv)

	resp, err := pb.NewKeystoreServiceClient(conn).GetKey(context.Background(), &pb.GetKeyRequest{KeyId: "k1", Backend: "software"})
	require.NoError(t, err)
	assert.Equal(t, map[string]any{"keyId": "k1", "backend": "software"}, gotArgs)
	assert.Equal(t, "k1", resp.GetKey().GetKeyId())
	assert.Equal(t, int32(2048), resp.GetKey().GetKeySize())
	assert.Equal(t, "PEM", resp.GetPublicKeyPem())
}

// TestToolConn_ToolRefusalKeepsItsCode proves a tool error carrying
// go-qrdb's envelope reaches the caller as an *RPCError with the
// classified code, not as a gRPC status.
func TestToolConn_ToolRefusalKeepsItsCode(t *testing.T) {
	srv := mcpserver.NewMCPServer("toolconn-test", "1.0.0", mcpserver.WithToolCapabilities(true))
	const tool = "xkms_v1_KeystoreService_GetKey"
	srv.AddTool(mcpgo.Tool{Name: tool}, func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		res := mcpgo.NewToolResultError("key k1 not found")
		res.StructuredContent = qrdbsdk.NewMCPErrorEnvelope(tool, qrdbsdk.MCPCodeNotFound, "key k1 not found")
		return res, nil
	})
	conn := connectToolConn(t, srv)

	_, err := pb.NewKeystoreServiceClient(conn).GetKey(context.Background(), &pb.GetKeyRequest{KeyId: "k1"})
	var rpcErr *RPCError
	require.ErrorAs(t, err, &rpcErr)
	assert.Equal(t, classifyWireCode(qrdbsdk.MCPCodeNotFound), rpcErr.Code)
	assert.Equal(t, "key k1 not found", rpcErr.Message)
}

// TestToolConn_MalformedResultIsRefused proves a result that is not the
// reply message's protojson is an *UnmarshalError, never a zero reply.
func TestToolConn_MalformedResultIsRefused(t *testing.T) {
	srv := mcpserver.NewMCPServer("toolconn-test", "1.0.0", mcpserver.WithToolCapabilities(true))
	srv.AddTool(mcpgo.Tool{Name: "xkms_v1_KeystoreService_GetKey"}, func(context.Context, mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		return mcpgo.NewToolResultText(`{"key":"not an object"}`), nil
	})
	conn := connectToolConn(t, srv)

	_, err := pb.NewKeystoreServiceClient(conn).GetKey(context.Background(), &pb.GetKeyRequest{KeyId: "k1"})
	var unmarshalErr *UnmarshalError
	require.ErrorAs(t, err, &unmarshalErr)
}

// TestToolConn_RefusesNonProtoAndStreams proves Invoke refuses values that
// are not protobuf messages and NewStream refuses every stream.
func TestToolConn_RefusesNonProtoAndStreams(t *testing.T) {
	conn := &toolConn{core: mcptool.NewClient(nil)}

	err := conn.Invoke(context.Background(), pb.KeystoreService_GetKey_FullMethodName, "not proto", &pb.GetKeyResponse{})
	var marshalErr *MarshalError
	require.ErrorAs(t, err, &marshalErr)
	assert.True(t, errors.Is(err, errNotProtoMessage))

	err = conn.Invoke(context.Background(), pb.KeystoreService_GetKey_FullMethodName, &pb.GetKeyRequest{}, "not proto")
	var unmarshalErr *UnmarshalError
	require.ErrorAs(t, err, &unmarshalErr)

	_, err = conn.NewStream(context.Background(), &grpc.StreamDesc{}, "/xkms.v1.KeystoreService/Any")
	assert.ErrorIs(t, err, errStreamingUnsupported)
}

// TestToolConn_NotConnected proves a call before Connect is refused with
// mcptool's not-connected error.
func TestToolConn_NotConnected(t *testing.T) {
	conn := &toolConn{core: mcptool.NewClient(nil)}
	err := conn.Invoke(context.Background(), pb.KeystoreService_GetKey_FullMethodName, &pb.GetKeyRequest{}, &pb.GetKeyResponse{})
	assert.ErrorIs(t, err, mcptool.ErrNotConnected)
}
