// Copyright (c) 2026 Automate The Things, LLC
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

// Package derivedmcp serves, on a plain mcp-go server, the MCP tools go-qrdb
// v0.59 derives from a module's gRPC methods, for tests that drive the CLI
// MCP transport against a real KeystoreService without a whole qrdb server.
//
// go-qrdb's derivation is not exported. This package reproduces its call
// shape: one tool per unary method, named after the full method with every
// "." and "/" turned into "_" (xkms.v1.KeystoreService/GetKey ->
// xkms_v1_KeystoreService_GetKey); the tool's arguments are the request
// message in protojson; the result is the reply message in protojson text;
// a failed RPC is a tool error carrying go-qrdb's MCP error envelope, whose
// code is the RPC's gRPC status code. It does not reproduce go-qrdb's
// permission check: tests of authorization run against the real server.
package derivedmcp

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"strings"

	mcpgo "github.com/mark3labs/mcp-go/mcp"
	mcpserver "github.com/mark3labs/mcp-go/server"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/encoding/protojson"
	"google.golang.org/protobuf/proto"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
)

// ErrNotProtoMessage is returned when a gRPC handler is handed, or returns,
// a value that is not a protobuf message.
var ErrNotProtoMessage = errors.New("derivedmcp: not a protobuf message")

var toolNamer = strings.NewReplacer(".", "_", "/", "_")

// ToolName returns the MCP tool go-qrdb derives for the gRPC full method
// ("/xkms.v1.KeystoreService/GetKey" -> "xkms_v1_KeystoreService_GetKey").
func ToolName(fullMethod string) string {
	return toolNamer.Replace(strings.TrimPrefix(fullMethod, "/"))
}

// Register adds to srv one derived tool per unary method of every service
// register registers (a module's RegisterGRPC). Streaming methods get no
// tool, as in go-qrdb. Each call runs through interceptors, first to last,
// as a gRPC server chains its unary interceptors: a test passes the gates
// the host puts in front of the module (the tenant gate, say) here.
func Register(srv *mcpserver.MCPServer, register func(grpc.ServiceRegistrar), interceptors ...grpc.UnaryServerInterceptor) {
	register(&registrar{srv: srv, interceptor: chainUnary(interceptors)})
}

// chainUnary composes interceptors into one, the first outermost; none
// composes to nil, which a generated method handler reads as "call the
// method directly".
func chainUnary(interceptors []grpc.UnaryServerInterceptor) grpc.UnaryServerInterceptor {
	switch len(interceptors) {
	case 0:
		return nil
	case 1:
		return interceptors[0]
	}
	return func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
		next := handler
		for i := len(interceptors) - 1; i >= 0; i-- {
			icpt, inner := interceptors[i], next
			next = func(ctx context.Context, req any) (any, error) {
				return icpt(ctx, req, info, inner)
			}
		}
		return next(ctx, req)
	}
}

type registrar struct {
	srv         *mcpserver.MCPServer
	interceptor grpc.UnaryServerInterceptor
}

// RegisterService adds the derived tools of desc's unary methods.
func (r *registrar) RegisterService(desc *grpc.ServiceDesc, impl any) {
	for i := range desc.Methods {
		md := desc.Methods[i]
		name := ToolName("/" + desc.ServiceName + "/" + md.MethodName)
		r.srv.AddTool(
			mcpgo.NewTool(name, mcpgo.WithDescription(desc.ServiceName+"."+md.MethodName)),
			toolHandler(name, impl, md.Handler, r.interceptor),
		)
	}
}

// toolHandler runs one unary gRPC handler as a derived MCP tool.
func toolHandler(name string, impl any, handler grpc.MethodHandler, interceptor grpc.UnaryServerInterceptor) mcpserver.ToolHandlerFunc {
	return func(ctx context.Context, req mcpgo.CallToolRequest) (*mcpgo.CallToolResult, error) {
		args, err := json.Marshal(req.GetArguments())
		if err != nil {
			return codedResult(name, codes.InvalidArgument, err.Error()), nil
		}
		dec := func(in any) error {
			msg, ok := in.(proto.Message)
			if !ok {
				return ErrNotProtoMessage
			}
			if err := protojson.Unmarshal(args, msg); err != nil {
				return status.Error(codes.InvalidArgument, fmt.Sprintf("decode %s arguments: %v", name, err))
			}
			return nil
		}
		out, err := handler(impl, ctx, dec, interceptor)
		if err != nil {
			st := status.Convert(err)
			return codedResult(name, st.Code(), st.Message()), nil
		}
		msg, ok := out.(proto.Message)
		if !ok {
			return codedResult(name, codes.Internal, ErrNotProtoMessage.Error()), nil
		}
		text, err := protojson.Marshal(msg)
		if err != nil {
			return codedResult(name, codes.Internal, err.Error()), nil
		}
		return mcpgo.NewToolResultText(string(text)), nil
	}
}

// codedResult is the tool error go-qrdb answers for a failed RPC.
func codedResult(tool string, code codes.Code, message string) *mcpgo.CallToolResult {
	res := mcpgo.NewToolResultError(message)
	res.StructuredContent = qrdbsdk.NewMCPErrorEnvelope(tool, wireCode(code), message)
	return res
}

// grpcToWire maps each gRPC status code onto its MCP code.
var grpcToWire = map[codes.Code]qrdbsdk.MCPCode{
	codes.Canceled:           qrdbsdk.MCPCodeCanceled,
	codes.Unknown:            qrdbsdk.MCPCodeUnknown,
	codes.InvalidArgument:    qrdbsdk.MCPCodeInvalidArgument,
	codes.DeadlineExceeded:   qrdbsdk.MCPCodeDeadlineExceeded,
	codes.NotFound:           qrdbsdk.MCPCodeNotFound,
	codes.AlreadyExists:      qrdbsdk.MCPCodeAlreadyExists,
	codes.PermissionDenied:   qrdbsdk.MCPCodePermissionDenied,
	codes.ResourceExhausted:  qrdbsdk.MCPCodeResourceExhausted,
	codes.FailedPrecondition: qrdbsdk.MCPCodeFailedPrecondition,
	codes.Aborted:            qrdbsdk.MCPCodeAborted,
	codes.OutOfRange:         qrdbsdk.MCPCodeOutOfRange,
	codes.Unimplemented:      qrdbsdk.MCPCodeUnimplemented,
	codes.Internal:           qrdbsdk.MCPCodeInternal,
	codes.Unavailable:        qrdbsdk.MCPCodeUnavailable,
	codes.DataLoss:           qrdbsdk.MCPCodeDataLoss,
	codes.Unauthenticated:    qrdbsdk.MCPCodeUnauthenticated,
}

// wireCode returns code's MCP code; an unmapped code is Internal.
func wireCode(code codes.Code) qrdbsdk.MCPCode {
	if c, ok := grpcToWire[code]; ok {
		return c
	}
	return qrdbsdk.MCPCodeInternal
}
