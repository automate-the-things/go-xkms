// Copyright (c) 2026 Jeremy Hahn
// Copyright (c) 2026 Automate The Things, LLC
//
// This file is part of go-xkms.

package grpc

import (
	"context"
	"math"
	"net"
	"strconv"
	"sync"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
	"github.com/jeremyhahn/go-xkms/pkg/api/transport"
)

// deviceKeystoreServer answers PairDevice and RevokeDevice, recording each
// request; a revoke of deniedID is refused with PermissionDenied as the
// server refuses a caller without device:revoke.
type deviceKeystoreServer struct {
	pb.UnimplementedKeystoreServiceServer
	mu       sync.Mutex
	pair     *pb.PairDeviceRequest
	pairs    int
	revoke   *pb.RevokeDeviceRequest
	deniedID string
}

func (s *deviceKeystoreServer) PairDevice(_ context.Context, req *pb.PairDeviceRequest) (*pb.PairDeviceResponse, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.pair = req
	s.pairs++
	return &pb.PairDeviceResponse{Id: req.GetId()}, nil
}

func (s *deviceKeystoreServer) RevokeDevice(_ context.Context, req *pb.RevokeDeviceRequest) (*pb.RevokeDeviceResponse, error) {
	if req.GetId() == s.deniedID {
		return nil, status.Error(codes.PermissionDenied, "device:revoke required")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.revoke = req
	return &pb.RevokeDeviceResponse{Id: req.GetId()}, nil
}

func newDeviceBufconnTransport(t *testing.T, srv pb.KeystoreServiceServer) *Transport {
	t.Helper()
	lis := bufconn.Listen(bufSize)
	gs := grpc.NewServer()
	pb.RegisterKeystoreServiceServer(gs, srv)
	go func() { _ = gs.Serve(lis) }()

	conn, err := grpc.NewClient(
		"passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = conn.Close()
		gs.Stop()
		_ = lis.Close()
	})
	return &Transport{
		config:    transport.DefaultConfig(),
		conn:      conn,
		client:    pb.NewKeystoreServiceClient(conn),
		connected: true,
	}
}

// TestPairDevice_SendsRequest proves PairDevice carries every field of the
// request to KeystoreService.PairDevice and returns the paired ID.
func TestPairDevice_SendsRequest(t *testing.T) {
	srv := &deviceKeystoreServer{}
	tr := newDeviceBufconnTransport(t, srv)

	resp, err := tr.PairDevice(context.Background(), &transport.PairDeviceRequest{
		ID: "phone-1", Name: "Phone", IdentityKey: []byte{1, 2, 3}, AttestationProtocolVersion: 2,
	})
	require.NoError(t, err)
	assert.Equal(t, "phone-1", resp.ID)

	srv.mu.Lock()
	defer srv.mu.Unlock()
	assert.True(t, proto.Equal(&pb.PairDeviceRequest{
		Id: "phone-1", Name: "Phone", IdentityKey: []byte{1, 2, 3}, AttestationProtocolVersion: 2,
	}, srv.pair), "server got %v", srv.pair)
}

// TestPairDevice_RefusesBeforeTheWire proves a nil request and an attestation
// protocol version outside int32's range are refused without a call, and an
// unconnected transport reports ErrNotConnected.
func TestPairDevice_RefusesBeforeTheWire(t *testing.T) {
	srv := &deviceKeystoreServer{}
	tr := newDeviceBufconnTransport(t, srv)

	_, err := tr.PairDevice(context.Background(), nil)
	require.ErrorIs(t, err, transport.ErrInvalidRequest)

	if strconv.IntSize == 64 {
		over := int64(math.MaxInt32) + 1
		_, err = tr.PairDevice(context.Background(), &transport.PairDeviceRequest{
			ID: "phone-1", IdentityKey: []byte{1}, AttestationProtocolVersion: int(over),
		})
		require.ErrorIs(t, err, transport.ErrInvalidRequest)
	}
	srv.mu.Lock()
	assert.Zero(t, srv.pairs)
	srv.mu.Unlock()

	_, err = (&Transport{}).PairDevice(context.Background(), &transport.PairDeviceRequest{ID: "phone-1"})
	require.ErrorIs(t, err, ErrNotConnected)
}

// TestRevokeDevice_SendsIDAndSurfacesRefusal proves RevokeDevice names the
// device to KeystoreService.RevokeDevice and keeps the server's
// PermissionDenied code on its error.
func TestRevokeDevice_SendsIDAndSurfacesRefusal(t *testing.T) {
	srv := &deviceKeystoreServer{deniedID: "denied"}
	tr := newDeviceBufconnTransport(t, srv)

	require.NoError(t, tr.RevokeDevice(context.Background(), "phone-1"))
	srv.mu.Lock()
	assert.Equal(t, "phone-1", srv.revoke.GetId())
	srv.mu.Unlock()

	err := tr.RevokeDevice(context.Background(), "denied")
	require.Error(t, err)
	assert.Equal(t, codes.PermissionDenied, status.Code(err))

	require.ErrorIs(t, (&Transport{}).RevokeDevice(context.Background(), "phone-1"), ErrNotConnected)
}
