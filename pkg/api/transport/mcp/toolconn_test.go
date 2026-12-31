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
	"io"
	"net/http"
	"net/http/httptest"
	"net/http/httputil"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"testing"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	mcpclient "github.com/mark3labs/mcp-go/client"
	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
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

// TestTransparencyLogToolNamesInDocs: each page that documents the
// transparency log verbs names the tool the node derives for every
// TransparencyLog RPC, and names no tool that belongs to no RPC.
func TestTransparencyLogToolNamesInDocs(t *testing.T) {
	registered := map[string]bool{}
	var verbs []string
	for _, method := range pb.KeystoreService_ServiceDesc.Methods {
		tool := derivedToolName("/" + pb.KeystoreService_ServiceDesc.ServiceName + "/" + method.MethodName)
		registered[tool] = true
		if strings.HasPrefix(method.MethodName, "TransparencyLog") {
			verbs = append(verbs, tool)
		}
	}
	require.Len(t, verbs, 4)

	toolName := regexp.MustCompile(`xkms_v1_KeystoreService_\w+`)
	for _, page := range []string{"transparency-log/engineering.md", "architecture/api.md"} {
		doc, err := os.ReadFile(filepath.Join("../../../../docs", page))
		require.NoError(t, err)
		named := toolName.FindAllString(string(doc), -1)
		assert.Subset(t, named, verbs, page)
		for _, tool := range named {
			assert.True(t, registered[tool], "%s names %s, which is the tool of no RPC", page, tool)
		}
	}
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

// bodyRecorder keeps the body of every POST that passes through it.
type bodyRecorder struct {
	mu     sync.Mutex
	bodies [][]byte
}

// take returns the recorded bodies and forgets them.
func (r *bodyRecorder) take() [][]byte {
	r.mu.Lock()
	defer r.mu.Unlock()
	bodies := r.bodies
	r.bodies = nil
	return bodies
}

// startRecordingProxy forwards to the mock server at addr and records what
// the client posts. With legacy set it answers server/discover as a server
// older than protocol version 2026-07-28 does.
func startRecordingProxy(t *testing.T, addr string, legacy bool) (string, *bodyRecorder) {
	t.Helper()
	rec := &bodyRecorder{}
	proxy := httputil.NewSingleHostReverseProxy(&url.URL{Scheme: "http", Host: addr})
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			proxy.ServeHTTP(w, r)
			return
		}
		body, err := io.ReadAll(r.Body)
		if err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		var msg struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		if err := json.Unmarshal(body, &msg); err != nil {
			http.Error(w, err.Error(), http.StatusBadRequest)
			return
		}
		if legacy && msg.Method == string(mcpgo.MethodServerDiscover) {
			w.Header().Set("Content-Type", "application/json")
			_, _ = io.WriteString(w, `{"jsonrpc":"2.0","id":`+string(msg.ID)+`,"error":{"code":-32601,"message":"method not found"}}`)
			return
		}
		rec.mu.Lock()
		rec.bodies = append(rec.bodies, body)
		rec.mu.Unlock()
		r.Body = io.NopCloser(strings.NewReader(string(body)))
		proxy.ServeHTTP(w, r)
	}))
	t.Cleanup(srv.Close)
	return strings.TrimPrefix(srv.URL, "http://"), rec
}

// maxAppraiseRequestBytes is the size of the JSON-RPC request body the MCP
// listener reads.
const maxAppraiseRequestBytes = 4 << 20

// TestToolConn_AppraiseRequestAtTheLimit: a request whose body, with the ID
// the client gave it, is exactly at the limit is sent, and one byte more is
// refused with no HTTP call. The size is taken from a body the client really
// sent, so it covers everything the client adds to the arguments.
func TestToolConn_AppraiseRequestAtTheLimit(t *testing.T) {
	for name, legacy := range map[string]bool{"metadata in every request": false, "initialize handshake": true} {
		t.Run(name, func(t *testing.T) {
			addr, cleanup := startMockServer(t, func(jsonrpcRequest) jsonrpcResponse {
				return jsonrpcResponse{Result: []byte(`{"status":"ok","checks":[{"name":"ima-log","outcome":"pass"}]}`)}
			})
			t.Cleanup(cleanup)
			proxyAddr, rec := startRecordingProxy(t, addr, legacy)
			tr := connectToMockServer(t, proxyAddr)
			t.Cleanup(func() { _ = tr.Close() })
			rec.take()

			// send appraises with a reference values name of n bytes, which
			// adds n bytes to the request.
			send := func(n int) error {
				_, err := tr.AppraiseAttestationQuote(t.Context(), &transport.AppraiseAttestationQuoteRequest{
					ReferenceValues: strings.Repeat("a", n), IMALog: make([]byte, 3<<20-3<<10),
				})
				return err
			}
			// sent is the size and the ID of the one body sent since the
			// last call.
			sent := func() (int, int64) {
				bodies := rec.take()
				require.Len(t, bodies, 1)
				var msg struct {
					ID     int64 `json:"id"`
					Params struct {
						Meta map[string]any `json:"_meta"`
					} `json:"params"`
				}
				require.NoError(t, json.Unmarshal(bodies[0], &msg))
				assert.Equal(t, legacy, msg.Params.Meta == nil, "the connection is not of the kind under test")
				return len(bodies[0]), msg.ID
			}
			digits := func(id int64) int { return len(strconv.FormatInt(id, 10)) }

			require.NoError(t, send(1))
			size, id := sent()
			// fill is the name length that brings the request after the one
			// numbered id to the limit: IDs count up by one.
			withoutName := size - 1 - digits(id)
			fill := func(id int64) int { return maxAppraiseRequestBytes - withoutName - digits(id+1) }
			require.Positive(t, fill(id))

			require.NoError(t, send(fill(id)))
			size, id = sent()
			assert.Equal(t, maxAppraiseRequestBytes, size)

			err := send(fill(id) + 1)
			assert.ErrorIs(t, err, errAppraiseRequestTooLarge)
			assert.ErrorContains(t, err, "the request takes 4194305 bytes, the limit is 4194304 bytes")
			assert.Empty(t, rec.take(), "a request over the limit was sent")
		})
	}
}
