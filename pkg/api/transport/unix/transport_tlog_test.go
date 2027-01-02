// Copyright (c) 2026 Jeremy Hahn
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

package unix_test

import (
	"context"
	"net"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	grpcapi "github.com/jeremyhahn/go-xkms/pkg/api/grpc"
	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	unixtransport "github.com/jeremyhahn/go-xkms/pkg/api/transport/unix"
	"github.com/jeremyhahn/go-xkms/pkg/auth"
	"github.com/jeremyhahn/go-xkms/pkg/testutil/tlogtest"
	"github.com/jeremyhahn/go-xkms/pkg/xkms"
)

// newTransparencyLogTransport connects a transport to the real gRPC service
// over the shared fixture, for its caller.
func newTransparencyLogTransport(t *testing.T) *unixtransport.Transport {
	t.Helper()
	svc, authorizer := tlogtest.NewService(t, auth.ActionGet, auth.ActionAppendExternal)
	srv := grpc.NewServer(grpc.UnaryInterceptor(func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, next grpc.UnaryHandler) (any, error) {
		return next(auth.WithIdentity(ctx, tlogtest.Caller()), req)
	}))
	pb.RegisterKeystoreServiceServer(srv, grpcapi.NewService(authorizer, nil, svc))
	lis := bufconn.Listen(1 << 20)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		assert.NoError(t, <-served)
	})
	conn, err := grpc.NewClient("passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return lis.DialContext(ctx) }),
		grpc.WithTransportCredentials(insecure.NewCredentials()))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, conn.Close()) })
	return unixtransport.NewConnected(conn)
}

func TestTransparencyLog_RoundTrip(t *testing.T) {
	tlogtest.RoundTrip(context.Background(), t, newTransparencyLogTransport(t))
}

// TestTransparencyLog_Refusals proves another tenant's log is not found, a nil
// request never reaches the wire, and a transport without a connection says
// so.
func TestTransparencyLog_Refusals(t *testing.T) {
	ctx := context.Background()
	tr := newTransparencyLogTransport(t)
	for name, call := range tlogtest.Calls(ctx, tr, tlogtest.ForeignTenant) {
		err := call()
		assert.Equal(t, codes.NotFound, status.Code(err), name)
		var refused *xkms.TenantBindingError
		assert.ErrorAs(t, err, &refused, name)
	}
	for name, call := range tlogtest.NilCalls(ctx, tr) {
		assert.ErrorIs(t, call(), pbconv.ErrNilRequest, name)
	}
	for name, call := range tlogtest.Calls(ctx, &unixtransport.Transport{}, "") {
		assert.ErrorIs(t, call(), unixtransport.ErrNotConnected, name)
	}
}
