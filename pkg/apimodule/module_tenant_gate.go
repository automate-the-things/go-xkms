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
	"log/slog"

	"google.golang.org/grpc"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"

	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
)

// tenantGatedServiceDesc copies src, running the xkms tenant gate
// (grpcapi.TenantUnaryInterceptor / TenantStreamInterceptor) in front of every
// method's implementation. registry resolves the barrier registry on every
// call; a nil resolver, or one yielding nil, leaves tenant enforcement off,
// as on every other xkms listener with no registry.
//
// The gate runs inside the handler, so it covers both ways go-qrdb v0.59
// calls a module method:
//
//   - gRPC: grpc-go passes the server's interceptor chain (qrdb's
//     authentication and per-RPC permission check) to the handler. The gate
//     is chained after it, so it reads the identity qrdb authenticated.
//   - MCP: the tool go-qrdb derives from the method (xkms_v1_KeystoreService_<Rpc>)
//     calls the handler with no interceptor, after the MCP authorization
//     middleware placed the caller's identity on ctx (go-qrdb
//     pkg/api/mcp moduleRPCToolHandler). The gate is the only interceptor.
//
// go-qrdb authorizes the call in the caller's own tenant but serves a tenant
// with no record as a logical-prefix tenant; it does not refuse a tenant the
// xkms barrier registry does not hold, or one whose barrier is sealed. The
// gate does: PermissionDenied "tenant not found" and Unavailable "tenant
// barrier is sealed", the answers the legacy gRPC, Unix and MCP listeners
// give.
func tenantGatedServiceDesc(src *grpc.ServiceDesc, registry BarrierRegistryResolver, logger *slog.Logger) *grpc.ServiceDesc {
	resolve := func() *qrdbsdk.BarrierRegistry {
		if registry == nil {
			return nil
		}
		return registry()
	}
	desc := &grpc.ServiceDesc{
		ServiceName: src.ServiceName,
		HandlerType: src.HandlerType,
		Metadata:    src.Metadata,
		Methods:     make([]grpc.MethodDesc, 0, len(src.Methods)),
		Streams:     make([]grpc.StreamDesc, 0, len(src.Streams)),
	}
	for _, md := range src.Methods {
		handler := md.Handler
		desc.Methods = append(desc.Methods, grpc.MethodDesc{
			MethodName: md.MethodName,
			Handler: func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
				gate := grpcapi.TenantUnaryInterceptor(resolve(), logger)
				if interceptor == nil {
					return handler(srv, ctx, dec, gate)
				}
				chained := func(ctx context.Context, req any, info *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
					return interceptor(ctx, req, info, func(ctx context.Context, req any) (any, error) {
						return gate(ctx, req, info, next)
					})
				}
				return handler(srv, ctx, dec, chained)
			},
		})
	}
	for _, sd := range src.Streams {
		handler := sd.Handler
		info := &grpc.StreamServerInfo{
			FullMethod:     "/" + src.ServiceName + "/" + sd.StreamName,
			IsClientStream: sd.ClientStreams,
			IsServerStream: sd.ServerStreams,
		}
		desc.Streams = append(desc.Streams, grpc.StreamDesc{
			StreamName:    sd.StreamName,
			ServerStreams: sd.ServerStreams,
			ClientStreams: sd.ClientStreams,
			Handler: func(srv any, ss grpc.ServerStream) error {
				return grpcapi.TenantStreamInterceptor(resolve(), logger)(srv, ss, info, handler)
			},
		})
	}
	return desc
}
