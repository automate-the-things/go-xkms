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
	"net/http"
	"slices"

	"google.golang.org/grpc"
	"google.golang.org/grpc/peer"

	qrdbsdk "github.com/jeremyhahn/go-qrdb/sdk/go"
	qrdbserver "github.com/jeremyhahn/go-qrdb/sdk/go/server"

	"github.com/jeremyhahn/go-xkms/pkg/metrics"
)

// go-qrdb's server takes no HTTP middleware and no gRPC interceptor from its
// host, so the modules record the request metrics (metrics.HTTPMiddleware,
// metrics.GRPCUnaryServerInterceptor) around the handlers they register. A
// request go-qrdb answers without calling a module handler is not counted.

// meteredRegistrar registers routes on r whose requests are counted.
type meteredRegistrar struct {
	r *qrdbserver.ModuleHTTPRegistrar
}

func (m meteredRegistrar) handle(method, pattern string, perm qrdbsdk.Permission, h http.HandlerFunc) {
	m.r.Handle(method, pattern, perm, metrics.HTTPMiddleware(h).ServeHTTP)
}

func (m meteredRegistrar) handlePublic(method, pattern string, h http.HandlerFunc) {
	m.r.HandlePublic(method, pattern, metrics.HTTPMiddleware(h).ServeHTTP)
}

// meteredServiceDesc copies src, counting every network gRPC call of its
// unary methods; the services the modules register have no streaming method.
// It wraps the whole method handler, so a call that go-qrdb's interceptors or
// the tenant gate refuse is counted with the status it is answered with.
func meteredServiceDesc(src *grpc.ServiceDesc) *grpc.ServiceDesc {
	record := metrics.GRPCUnaryServerInterceptor()
	desc := *src
	desc.Methods = slices.Clone(src.Methods)
	for i, md := range src.Methods {
		info := &grpc.UnaryServerInfo{FullMethod: "/" + src.ServiceName + "/" + md.MethodName}
		desc.Methods[i].Handler = func(srv any, ctx context.Context, dec func(any) error, interceptor grpc.UnaryServerInterceptor) (any, error) {
			if !isNetworkGRPC(ctx, interceptor) {
				return md.Handler(srv, ctx, dec, interceptor)
			}
			return record(ctx, nil, info, func(ctx context.Context, _ any) (any, error) {
				return md.Handler(srv, ctx, dec, interceptor)
			})
		}
	}
	return &desc
}

// isNetworkGRPC reports whether a method handler was called for a request on
// the network gRPC listener. go-qrdb calls the same handler from the MCP tool
// and the REST route it derives from the method, with no interceptor, and from
// its unix listener, whose peers have a unix address.
func isNetworkGRPC(ctx context.Context, interceptor grpc.UnaryServerInterceptor) bool {
	if interceptor == nil {
		return false
	}
	p, ok := peer.FromContext(ctx)
	return !ok || p.Addr == nil || p.Addr.Network() != "unix"
}
