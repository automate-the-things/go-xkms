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

package unix

import (
	"context"
	"net"
	"sync/atomic"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"
	"google.golang.org/grpc/test/bufconn"
	"google.golang.org/protobuf/proto"

	"github.com/jeremyhahn/go-xkms/pkg/api/transport"

	pb "github.com/jeremyhahn/go-xkms/pkg/api/grpc/proto/xkmsv1"
)

const otaBadBoard = "Bad--Board"

// otaImageServer answers the OTA image-key RPCs the way the xkmsd unix-socket
// gRPC server does: a malformed board id is InvalidArgument, any other board
// gets a response naming its key.
type otaImageServer struct {
	pb.UnimplementedKeystoreServiceServer
}

func (otaImageServer) CreateOTAImageKey(_ context.Context, req *pb.OTAImageKeyRequest) (*pb.GenerateKeyResponse, error) {
	if req.BoardId == otaBadBoard {
		return nil, status.Error(codes.InvalidArgument, "invalid board id")
	}
	return &pb.GenerateKeyResponse{KeyId: "ota-image-" + req.BoardId}, nil
}

func (otaImageServer) RotateOTAImageKey(_ context.Context, req *pb.OTAImageKeyRequest) (*pb.RotateKeyResponse, error) {
	if req.BoardId == otaBadBoard {
		return nil, status.Error(codes.InvalidArgument, "invalid board id")
	}
	return &pb.RotateKeyResponse{KeyId: "ota-image-" + req.BoardId, KeyVersion: 2}, nil
}

func (otaImageServer) ExportOTAImagePublicKey(_ context.Context, req *pb.OTAImageKeyRequest) (*pb.OTAImagePublicKeyResponse, error) {
	if req.BoardId == otaBadBoard {
		return nil, status.Error(codes.InvalidArgument, "invalid board id")
	}
	return &pb.OTAImagePublicKeyResponse{
		KeyId: "ota-image-" + req.BoardId, BoardId: req.BoardId, Version: 2,
		Raw: make([]byte, 64), CoseKey: []byte{0xa5},
	}, nil
}

func (otaImageServer) SignOTAImage(_ context.Context, req *pb.SignOTAImageRequest) (*pb.OTAImageSignResponse, error) {
	if req.BoardId == otaBadBoard {
		return nil, status.Error(codes.InvalidArgument, "invalid board id")
	}
	if string(req.Data) != "image" {
		return nil, status.Error(codes.InvalidArgument, "unexpected data")
	}
	return &pb.OTAImageSignResponse{Signature: []byte("sig"), KeyVersion: 2}, nil
}

func newOTAImageTransport(t *testing.T) *Transport {
	t.Helper()
	return newOTATransportTo(t, otaImageServer{})
}

// newOTATransportTo returns a transport connected to server.
func newOTATransportTo(t *testing.T, server pb.KeystoreServiceServer, opts ...grpc.ServerOption) *Transport {
	t.Helper()
	lis := bufconn.Listen(bufSize)
	srv := grpc.NewServer(opts...)
	pb.RegisterKeystoreServiceServer(srv, server)
	served := make(chan error, 1)
	go func() { served <- srv.Serve(lis) }()

	conn, err := grpc.NewClient(
		"passthrough:///bufconn",
		grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) {
			return lis.DialContext(ctx)
		}),
		grpc.WithTransportCredentials(insecure.NewCredentials()),
	)
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, conn.Close())
		srv.Stop()
		assert.NoError(t, <-served)
	})

	return &Transport{
		config:    transport.DefaultConfig(),
		conn:      conn,
		client:    pb.NewKeystoreServiceClient(conn),
		connected: true,
	}
}

func TestOTAImageKey_Unix(t *testing.T) {
	tr := newOTAImageTransport(t)
	ctx := context.Background()

	created, err := tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, "ota-image-cm4", created.KeyID)

	rotated, err := tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), rotated.KeyVersion)

	signed, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{Backend: "software", BoardID: "cm4", Data: []byte("image")})
	require.NoError(t, err)
	assert.Equal(t, []byte("sig"), signed.Signature)
	assert.Equal(t, uint32(2), signed.KeyVersion)
}

func TestOTAImageKey_Unix_ExportPublicKey(t *testing.T) {
	tr := newOTAImageTransport(t)

	got, err := tr.ExportOTAImagePublicKey(context.Background(), &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4"})
	require.NoError(t, err)
	assert.Equal(t, "ota-image-cm4", got.KeyID)
	assert.Equal(t, "cm4", got.BoardID)
	assert.Equal(t, uint32(2), got.Version)
	assert.Len(t, got.Raw, 64)
	assert.Equal(t, []byte{0xa5}, got.COSEKey)

	_, err = tr.ExportOTAImagePublicKey(context.Background(), &transport.OTAImageKeyRequest{Backend: "software", BoardID: otaBadBoard})
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
}

func TestOTAImageKey_Unix_InvalidBoard(t *testing.T) {
	tr := newOTAImageTransport(t)
	ctx := context.Background()

	calls := map[string]func() error{
		"create": func() error {
			_, err := tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: otaBadBoard})
			return err
		},
		"rotate": func() error {
			_, err := tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{Backend: "software", BoardID: otaBadBoard})
			return err
		},
		"sign": func() error {
			_, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{Backend: "software", BoardID: otaBadBoard, Data: []byte("image")})
			return err
		},
	}
	for name, call := range calls {
		t.Run(name, func(t *testing.T) {
			assert.Equal(t, codes.InvalidArgument, status.Code(call()))
		})
	}
}

func TestOTAImageKey_Unix_NotConnected(t *testing.T) {
	tr := &Transport{config: transport.DefaultConfig()}
	ctx := context.Background()

	_, err := tr.CreateOTAImageKey(ctx, &transport.OTAImageKeyRequest{BoardID: "cm4"})
	assert.ErrorIs(t, err, ErrNotConnected)
	_, err = tr.RotateOTAImageKey(ctx, &transport.OTAImageKeyRequest{BoardID: "cm4"})
	assert.ErrorIs(t, err, ErrNotConnected)
	_, err = tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{BoardID: "cm4"})
	assert.ErrorIs(t, err, ErrNotConnected)
}

// otaPairServer records the OTA image-key requests it gets and answers with
// every field of a pair set.
type otaPairServer struct {
	pb.UnimplementedKeystoreServiceServer
	keyRequests chan *pb.OTAImageKeyRequest
	signRequest chan *pb.SignOTAImageRequest
}

func (s *otaPairServer) CreateOTAImageKey(_ context.Context, req *pb.OTAImageKeyRequest) (*pb.GenerateKeyResponse, error) {
	s.keyRequests <- req
	return &pb.GenerateKeyResponse{}, nil
}

func (s *otaPairServer) RotateOTAImageKey(_ context.Context, req *pb.OTAImageKeyRequest) (*pb.RotateKeyResponse, error) {
	s.keyRequests <- req
	return &pb.RotateKeyResponse{}, nil
}

func (s *otaPairServer) ExportOTAImagePublicKey(_ context.Context, req *pb.OTAImageKeyRequest) (*pb.OTAImagePublicKeyResponse, error) {
	s.keyRequests <- req
	return &pb.OTAImagePublicKeyResponse{
		KeyId: "ota-image-cm4", BoardId: "cm4", Version: 7,
		Raw: []byte("raw"), CoseKey: []byte("cose-key"), Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumRaw: []byte("post-quantum-raw"), PostQuantumCoseKey: []byte("post-quantum-cose-key"),
	}, nil
}

func (s *otaPairServer) SignOTAImage(_ context.Context, req *pb.SignOTAImageRequest) (*pb.OTAImageSignResponse, error) {
	s.signRequest <- req
	return &pb.OTAImageSignResponse{
		Signature: []byte("signature"), Algorithm: "ECDSA-SHA256+HSS-LMS", KeyVersion: 7,
		Hash: "SHA-256", PostQuantumSignature: []byte("post-quantum-signature"),
	}, nil
}

func TestOTAImageKey_Unix_PairFields(t *testing.T) {
	t.Run("values", func(t *testing.T) {
		checkOTAPairFields(t, "pq-store", 3, "LMS_SHA256_M32_H10", "LMOTS_SHA256_N32_W4", []byte("post-quantum-data"))
	})
	t.Run("zero values", func(t *testing.T) {
		checkOTAPairFields(t, "", 0, "", "", []byte{})
	})
}

// checkOTAPairFields sends every field of a pair, with the values given,
// and checks that each one arrives, and that each field of the answer does.
func checkOTAPairFields(t *testing.T, pqBackend string, levels uint32, lmsType, lmotsType string, pqData []byte) {
	t.Helper()
	server := &otaPairServer{
		keyRequests: make(chan *pb.OTAImageKeyRequest, 4),
		signRequest: make(chan *pb.SignOTAImageRequest, 1),
	}
	tr := newOTATransportTo(t, server)
	ctx := context.Background()

	keyReq := &transport.OTAImageKeyRequest{
		Backend: "software", BoardID: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumBackend: &pqBackend, HSSLevels: &levels,
		LMSType: &lmsType, LMOTSType: &lmotsType,
	}
	_, err := tr.CreateOTAImageKey(ctx, keyReq)
	require.NoError(t, err)
	_, err = tr.RotateOTAImageKey(ctx, keyReq)
	require.NoError(t, err)
	exported, err := tr.ExportOTAImagePublicKey(ctx, keyReq)
	require.NoError(t, err)
	assert.Equal(t, &transport.OTAImagePublicKeyResponse{
		KeyID: "ota-image-cm4", BoardID: "cm4", Version: 7,
		Raw: []byte("raw"), COSEKey: []byte("cose-key"), Algorithm: "ECDSA-SHA256+HSS-LMS",
		PostQuantumRaw: []byte("post-quantum-raw"), PostQuantumCOSEKey: []byte("post-quantum-cose-key"),
	}, exported)
	signed, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{
		Backend: "software", BoardID: "cm4", Data: []byte("classical-digest"),
		DataIsDigest: true, PostQuantumData: pqData,
	})
	require.NoError(t, err)
	assert.Equal(t, &transport.OTAImageSignResponse{
		Signature: []byte("signature"), Algorithm: "ECDSA-SHA256+HSS-LMS", KeyVersion: 7,
		Hash: "SHA-256", PostQuantumSignature: []byte("post-quantum-signature"),
	}, signed)

	require.Len(t, server.keyRequests, 4, "the three key calls, and the export before the sign request")
	for range 3 {
		got := <-server.keyRequests
		assert.True(t, proto.Equal(&pb.OTAImageKeyRequest{
			Backend: "software", BoardId: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
			PostQuantumBackend: &pqBackend, HssLevels: &levels,
			LmsType: &lmsType, LmotsType: &lmotsType,
		}, got), "server got %v", got)
	}
	before := <-server.keyRequests
	assert.True(t, proto.Equal(&pb.OTAImageKeyRequest{
		Backend: "software", BoardId: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS",
	}, before), "server got %v", before)
	require.Len(t, server.signRequest, 1)
	got := <-server.signRequest
	assert.True(t, proto.Equal(&pb.SignOTAImageRequest{
		Backend: "software", BoardId: "cm4", Data: []byte("classical-digest"),
		DataIsDigest: true, PostQuantumData: pqData,
	}, got), "server got %v", got)
}

// TestOTAImageKey_Unix_ServerWithoutPairs checks that a server that ignores the
// fields of a pair makes, rotates and uses no key for a pair's request, and
// that its classical answer is not returned.
func TestOTAImageKey_Unix_ServerWithoutPairs(t *testing.T) {
	var calls atomic.Int32
	tr := newOTATransportTo(t, otaImageServer{}, grpc.UnaryInterceptor(
		func(ctx context.Context, req any, _ *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			calls.Add(1)
			return handler(ctx, req)
		}))
	ctx := context.Background()
	levels := uint32(1)

	for _, algorithm := range []string{"", "ES256"} {
		req := &transport.OTAImageKeyRequest{Backend: "software", BoardID: "cm4", Algorithm: algorithm, HSSLevels: &levels}
		created, err := tr.CreateOTAImageKey(ctx, req)
		assert.ErrorIs(t, err, transport.ErrInvalidRequest)
		assert.Nil(t, created)
		rotated, err := tr.RotateOTAImageKey(ctx, req)
		assert.ErrorIs(t, err, transport.ErrInvalidRequest)
		assert.Nil(t, rotated)
		exported, err := tr.ExportOTAImagePublicKey(ctx, req)
		assert.ErrorIs(t, err, transport.ErrInvalidRequest)
		assert.Nil(t, exported)
	}
	assert.Zero(t, calls.Load(), "a request without the pair's name is not sent")

	exported, err := tr.ExportOTAImagePublicKey(ctx, &transport.OTAImageKeyRequest{
		Backend: "software", BoardID: "cm4", Algorithm: "ECDSA-SHA256+HSS-LMS", HSSLevels: &levels,
	})
	assert.ErrorIs(t, err, transport.ErrInvalidResponse)
	assert.Nil(t, exported)
	signed, err := tr.SignOTAImage(ctx, &transport.OTAImageSignRequest{
		Backend: "software", BoardID: "cm4", Data: []byte("image"), PostQuantumData: []byte("image"),
	})
	assert.ErrorIs(t, err, transport.ErrInvalidResponse)
	assert.Nil(t, signed)
	assert.Equal(t, int32(2), calls.Load(), "two exports, and no request to sign")
}
