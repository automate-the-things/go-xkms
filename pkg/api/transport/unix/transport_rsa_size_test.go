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

package unix

import (
	"context"
	"errors"
	"net"
	"testing"

	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"

	"github.com/jeremyhahn/go-xkms/pkg/api/grpc/pbconv"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
	"github.com/jeremyhahn/go-xkms/pkg/types"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

// rsaSizeRefusingServer refuses every WrapKeyByID the way the daemon refuses
// an RSA wrapping key outside the size range.
type rsaSizeRefusingServer struct {
	pb.UnimplementedKeystoreServiceServer
}

func (s *rsaSizeRefusingServer) WrapKeyByID(context.Context, *pb.WrapKeyByIDRequest) (*pb.WrapKeyByIDResponse, error) {
	cause := &types.RSAKeySizeError{Requested: 1024}
	return nil, pbconv.WithRSAKeySize(status.Error(codes.InvalidArgument, cause.Error()), cause)
}

// TestWrapKeyByIDKeepsRSAKeySizeRefusal pins that an RSA wrapping key refused
// for its size reaches the caller of the unix-socket transport -- the PKCS#11
// module's default -- as a types.RSAKeySizeError, which C_WrapKey reports as
// CKR_WRAPPING_KEY_SIZE_RANGE, and not as a bare InvalidArgument status.
func TestWrapKeyByIDKeepsRSAKeySizeRefusal(t *testing.T) {
	lis := bufconn.Listen(bufSize)
	srv := grpc.NewServer()
	pb.RegisterKeystoreServiceServer(srv, &rsaSizeRefusingServer{})
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(func() {
		srv.Stop()
		_ = lis.Close()
	})

	conn, err := grpc.NewClient(
		"passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() { _ = conn.Close() })

	cfg := transport.DefaultConfig()
	cfg.Address = "/tmp/test-rsa-size.sock"
	tr := &Transport{config: cfg, conn: conn, client: pb.NewKeystoreServiceClient(conn), connected: true}

	_, err = tr.WrapKeyByID(context.Background(), &transport.WrapKeyByIDRequest{
		WrappingKeyID: "kek", TargetKeyID: "target", Algorithm: "RSA_OAEP_SHA256",
	})
	require.Error(t, err)

	var sizeErr *types.RSAKeySizeError
	require.True(t, errors.As(err, &sizeErr), "error %v lost its RSA key size type", err)
	require.Equal(t, 1024, sizeErr.Requested)
	require.Equal(t, codes.InvalidArgument, status.Code(err))
}
